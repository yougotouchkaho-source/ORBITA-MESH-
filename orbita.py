from __future__ import annotations

import argparse
from contextlib import closing
import base64
import hashlib
import json
import os
import secrets
import socket
import sqlite3
import struct
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

APP_DIR = Path(os.environ.get("ORBITA_HOME", Path.home() / ".orbita"))
IDENTITY_FILE = APP_DIR / "identity.ed25519"
DB_FILE = APP_DIR / "mesh.sqlite3"
TRUST_FILE = APP_DIR / "trusted_peers.json"
MAX_FRAME = 1_048_576
DISCOVERY_GROUP = "239.255.47.83"
DISCOVERY_PORT = 47832
DISCOVERY_PROTOCOL = "ORBITA-DISCOVERY-v1"
DISCOVERY_MAX_AGE = 30


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def unb64(value: str) -> bytes:
    return base64.b64decode(value.encode("ascii"), validate=True)


def raw_public(key: Any) -> bytes:
    return key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def fingerprint(public_key: bytes) -> str:
    return hashlib.sha256(public_key).hexdigest()


def ensure_identity() -> Ed25519PrivateKey:
    APP_DIR.mkdir(parents=True, exist_ok=True)
    if IDENTITY_FILE.exists():
        key = serialization.load_pem_private_key(IDENTITY_FILE.read_bytes(), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise RuntimeError("Stored identity is not an Ed25519 private key")
        if os.name != "nt":
            os.chmod(IDENTITY_FILE, 0o600)
        return key
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    fd = os.open(IDENTITY_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(pem)
    return key


def init_db() -> None:
    APP_DIR.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(DB_FILE)) as db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS messages (
                id TEXT PRIMARY KEY,
                peer_fingerprint TEXT NOT NULL,
                direction TEXT NOT NULL CHECK(direction IN ('in','out')),
                body TEXT NOT NULL,
                created_at REAL NOT NULL
            )
        """)
        db.execute("CREATE INDEX IF NOT EXISTS idx_messages_created ON messages(created_at)")
        db.execute("""
            CREATE TABLE IF NOT EXISTS peers (
                fingerprint TEXT PRIMARY KEY,
                public_key BLOB NOT NULL,
                address TEXT NOT NULL,
                tcp_port INTEGER NOT NULL,
                node_name TEXT NOT NULL,
                last_seen REAL NOT NULL
            )
        """)
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA busy_timeout=5000")
        db.commit()


def load_trusted() -> set[str]:
    if not TRUST_FILE.exists():
        return set()
    try:
        values = json.loads(TRUST_FILE.read_text("utf-8"))
        return set(values)
    except (ValueError, OSError):
        raise RuntimeError("Trusted peer file is invalid; refusing to continue")


def save_trusted(values: set[str]) -> None:
    APP_DIR.mkdir(parents=True, exist_ok=True)
    temp = TRUST_FILE.with_suffix(".tmp")
    temp.write_text(json.dumps(sorted(values), indent=2), "utf-8")
    os.chmod(temp, 0o600)
    temp.replace(TRUST_FILE)


def recv_exact(sock: socket.socket, count: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < count:
        part = sock.recv(count - len(chunks))
        if not part:
            raise ConnectionError("Peer closed the connection")
        chunks.extend(part)
    return bytes(chunks)


def send_frame(sock: socket.socket, payload: bytes) -> None:
    if len(payload) > MAX_FRAME:
        raise ValueError("Frame exceeds maximum size")
    sock.sendall(struct.pack("!I", len(payload)) + payload)


def recv_frame(sock: socket.socket) -> bytes:
    size = struct.unpack("!I", recv_exact(sock, 4))[0]
    if size > MAX_FRAME:
        raise ValueError("Incoming frame exceeds maximum size")
    return recv_exact(sock, size)


def send_json(sock: socket.socket, value: dict[str, Any]) -> None:
    send_frame(sock, json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))


def recv_json(sock: socket.socket) -> dict[str, Any]:
    value = json.loads(recv_frame(sock).decode("utf-8"))
    if not isinstance(value, dict):
        raise ValueError("Expected JSON object")
    return value


class SecureChannel:
    """Authenticated ephemeral X25519 + HKDF + ChaCha20-Poly1305 channel."""

    def __init__(self, sock: socket.socket, identity: Ed25519PrivateKey, peer_fp: str):
        self.sock = sock
        self.identity = identity
        self.peer_fp = peer_fp
        self.send_key = b""
        self.recv_key = b""
        self.send_seq = 0
        self.recv_seq = 0

    def handshake(self, *, initiator: bool, trusted_fingerprints: set[str]) -> None:
        """Authenticate the remote identity and derive directional session keys."""
        ephemeral = X25519PrivateKey.generate()
        nonce = secrets.token_bytes(32)
        identity_pub = raw_public(self.identity.public_key())
        ephemeral_pub = raw_public(ephemeral.public_key())

        def make_hello() -> dict[str, str]:
            signed = b"ORBITA-MESH-v1|" + identity_pub + ephemeral_pub + nonce
            return {
                "protocol": "ORBITA-MESH-v1",
                "identity": b64(identity_pub),
                "ephemeral": b64(ephemeral_pub),
                "nonce": b64(nonce),
                "signature": b64(self.identity.sign(signed)),
            }

        if initiator:
            send_json(self.sock, make_hello())
            remote = recv_json(self.sock)
        else:
            remote = recv_json(self.sock)
            send_json(self.sock, make_hello())

        if remote.get("protocol") != "ORBITA-MESH-v1":
            raise ValueError("Protocol mismatch")
        remote_identity = unb64(remote["identity"])
        remote_ephemeral = unb64(remote["ephemeral"])
        remote_nonce = unb64(remote["nonce"])
        remote_signature = unb64(remote["signature"])
        if len(remote_identity) != 32 or len(remote_ephemeral) != 32 or len(remote_nonce) != 32:
            raise ValueError("Malformed handshake key material")
        peer_fp = fingerprint(remote_identity)
        if peer_fp not in trusted_fingerprints:
            raise PermissionError(f"Untrusted peer {peer_fp}; verify fingerprint and add it with: orbita trust {peer_fp}")
        Ed25519PublicKey.from_public_bytes(remote_identity).verify(
            remote_signature,
            b"ORBITA-MESH-v1|" + remote_identity + remote_ephemeral + remote_nonce,
        )

        shared = ephemeral.exchange(X25519PublicKey.from_public_bytes(remote_ephemeral))
        transcript = b"".join(sorted((
            identity_pub + ephemeral_pub + nonce,
            remote_identity + remote_ephemeral + remote_nonce,
        )))
        material = HKDF(
            algorithm=hashes.SHA256(),
            length=64,
            salt=hashlib.sha256(transcript).digest(),
            info=b"ORBITA-MESH-v1-session",
        ).derive(shared)
        low_to_high, high_to_low = material[:32], material[32:]
        if identity_pub < remote_identity:
            self.send_key, self.recv_key = low_to_high, high_to_low
        else:
            self.send_key, self.recv_key = high_to_low, low_to_high
        self.peer_fp = peer_fp

    def send(self, value: dict[str, Any]) -> None:
        nonce = self.send_seq.to_bytes(12, "big")
        aad = b"ORBITA-MESH-v1|" + self.send_seq.to_bytes(8, "big")
        ciphertext = ChaCha20Poly1305(self.send_key).encrypt(
            nonce, json.dumps(value, ensure_ascii=False).encode("utf-8"), aad
        )
        send_frame(self.sock, self.send_seq.to_bytes(8, "big") + ciphertext)
        self.send_seq += 1

    def receive(self) -> dict[str, Any]:
        frame = recv_frame(self.sock)
        if len(frame) < 8:
            raise ValueError("Malformed encrypted frame")
        seq = int.from_bytes(frame[:8], "big")
        if seq != self.recv_seq:
            raise ValueError("Unexpected sequence number; replay or reordering detected")
        nonce = seq.to_bytes(12, "big")
        aad = b"ORBITA-MESH-v1|" + seq.to_bytes(8, "big")
        plaintext = ChaCha20Poly1305(self.recv_key).decrypt(nonce, frame[8:], aad)
        self.recv_seq += 1
        value = json.loads(plaintext.decode("utf-8"))
        if not isinstance(value, dict):
            raise ValueError("Expected encrypted JSON object")
        return value


def store_message(peer_fp: str, direction: str, body: str, message_id: str) -> bool:
    """Persist a message exactly once; reject reuse of an ID for different content."""
    if direction not in {"in", "out"}:
        raise ValueError("Invalid message direction")
    if len(peer_fp) != 64 or any(c not in "0123456789abcdef" for c in peer_fp):
        raise ValueError("Invalid peer fingerprint")
    if not message_id or len(message_id) > 80:
        raise ValueError("Invalid message id")
    init_db()
    with closing(sqlite3.connect(DB_FILE, timeout=5)) as db:
        db.execute("PRAGMA busy_timeout=5000")
        existing = db.execute(
            "SELECT peer_fingerprint, body FROM messages WHERE id=?", (message_id,)
        ).fetchone()
        if existing:
            if existing != (peer_fp, body):
                raise ValueError("Message ID collision: existing message differs")
            return False
        db.execute(
            "INSERT INTO messages(id,peer_fingerprint,direction,body,created_at) VALUES(?,?,?,?,?)",
            (message_id, peer_fp, direction, body, time.time()),
        )
        db.commit()
        return True


def list_messages(limit: int = 50, peer_fp: str | None = None) -> list[tuple]:
    """Return newest local messages, optionally filtered by peer fingerprint."""
    if not 1 <= limit <= 500:
        raise ValueError("Limit must be between 1 and 500")
    init_db()
    with closing(sqlite3.connect(DB_FILE)) as db:
        if peer_fp:
            return db.execute(
                """SELECT id, peer_fingerprint, direction, body, created_at
                   FROM messages WHERE peer_fingerprint=?
                   ORDER BY created_at DESC LIMIT ?""",
                (peer_fp, limit),
            ).fetchall()
        return db.execute(
            """SELECT id, peer_fingerprint, direction, body, created_at
               FROM messages ORDER BY created_at DESC LIMIT ?""",
            (limit,),
        ).fetchall()


def save_discovered_peer(peer: dict[str, Any]) -> None:
    """Persist a signature-verified LAN peer, keyed by its identity fingerprint."""
    required = {"fingerprint", "public_key", "address", "tcp_port", "node_name", "timestamp"}
    if not required.issubset(peer):
        raise ValueError("Incomplete discovered peer")
    if fingerprint(peer["public_key"]) != peer["fingerprint"]:
        raise ValueError("Peer public key does not match fingerprint")
    if not 1 <= int(peer["tcp_port"]) <= 65535:
        raise ValueError("Invalid peer TCP port")
    init_db()
    with closing(sqlite3.connect(DB_FILE, timeout=5)) as db:
        db.execute("PRAGMA busy_timeout=5000")
        db.execute("""INSERT INTO peers(fingerprint,public_key,address,tcp_port,node_name,last_seen)
                      VALUES(?,?,?,?,?,?)
                      ON CONFLICT(fingerprint) DO UPDATE SET
                        public_key=excluded.public_key, address=excluded.address,
                        tcp_port=excluded.tcp_port, node_name=excluded.node_name,
                        last_seen=excluded.last_seen""",
                   (peer["fingerprint"], peer["public_key"], peer["address"],
                    int(peer["tcp_port"]), peer["node_name"], float(peer["timestamp"])))
        db.commit()


def list_peers() -> list[tuple]:
    """Return previously discovered peers, newest sightings first."""
    init_db()
    with closing(sqlite3.connect(DB_FILE)) as db:
        return db.execute("""SELECT fingerprint,address,tcp_port,node_name,last_seen
                              FROM peers ORDER BY last_seen DESC""").fetchall()


def get_peer(peer_fp: str) -> tuple | None:
    init_db()
    with closing(sqlite3.connect(DB_FILE)) as db:
        return db.execute("""SELECT fingerprint,address,tcp_port,node_name,last_seen
                              FROM peers WHERE fingerprint=?""", (peer_fp,)).fetchone()


def make_discovery_beacon(identity: Ed25519PrivateKey, tcp_port: int, *,
                          node_name: str | None = None, now: int | None = None) -> bytes:
    """Create a signed, self-identifying LAN discovery beacon."""
    if not 1 <= tcp_port <= 65535:
        raise ValueError("TCP port must be between 1 and 65535")
    public_key = raw_public(identity.public_key())
    payload = {
        "protocol": DISCOVERY_PROTOCOL,
        "public_key": b64(public_key),
        "fingerprint": fingerprint(public_key),
        "tcp_port": tcp_port,
        "timestamp": int(time.time() if now is None else now),
        "node_name": (node_name or socket.gethostname())[:64],
    }
    signed = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return json.dumps({"payload": payload, "signature": b64(identity.sign(signed))},
                      separators=(",", ":")).encode("utf-8")


def parse_discovery_beacon(packet: bytes, *, now: int | None = None) -> dict[str, Any]:
    """Validate identity, signature and freshness of a discovery beacon."""
    if len(packet) > 2048:
        raise ValueError("Discovery beacon too large")
    envelope = json.loads(packet.decode("utf-8"))
    if not isinstance(envelope, dict) or set(envelope) != {"payload", "signature"}:
        raise ValueError("Invalid discovery envelope")
    payload = envelope["payload"]
    required = {"protocol", "public_key", "fingerprint", "tcp_port", "timestamp", "node_name"}
    if not isinstance(payload, dict) or set(payload) != required:
        raise ValueError("Invalid discovery payload")
    if payload["protocol"] != DISCOVERY_PROTOCOL:
        raise ValueError("Unsupported discovery protocol")
    public_key = unb64(payload["public_key"])
    if len(public_key) != 32 or fingerprint(public_key) != payload["fingerprint"]:
        raise ValueError("Discovery identity fingerprint mismatch")
    port, stamp = payload["tcp_port"], payload["timestamp"]
    if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
        raise ValueError("Invalid discovery TCP port")
    if not isinstance(stamp, int) or isinstance(stamp, bool):
        raise ValueError("Invalid discovery timestamp")
    current = int(time.time() if now is None else now)
    if abs(current - stamp) > DISCOVERY_MAX_AGE:
        raise ValueError("Stale discovery beacon")
    if not isinstance(payload["node_name"], str) or len(payload["node_name"]) > 64:
        raise ValueError("Invalid discovery node name")
    signed = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    Ed25519PublicKey.from_public_bytes(public_key).verify(unb64(envelope["signature"]), signed)
    return {"fingerprint": payload["fingerprint"], "public_key": public_key,
            "tcp_port": port, "timestamp": stamp, "node_name": payload["node_name"]}


def discovery_sender(tcp_port: int, stop_event: Any) -> None:
    """Advertise this node on the local IPv4 multicast link."""
    packet = make_discovery_beacon(ensure_identity(), tcp_port)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP) as sock:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
        while not stop_event.is_set():
            try:
                sock.sendto(packet, (DISCOVERY_GROUP, DISCOVERY_PORT))
            except OSError as exc:
                print(f"Discovery advertisement failed: {exc}", file=sys.stderr)
            stop_event.wait(3.0)


def cmd_discover(args: argparse.Namespace) -> int:
    if not 1 <= args.timeout <= 300:
        raise ValueError("Discovery timeout must be between 1 and 300 seconds")
    seen: dict[str, dict[str, Any]] = {}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind(("", DISCOVERY_PORT))
            membership = socket.inet_aton(DISCOVERY_GROUP) + socket.inet_aton("0.0.0.0")
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, membership)
        except OSError as exc:
            raise RuntimeError(f"Cannot join LAN discovery multicast group: {exc}") from exc
        deadline = time.monotonic() + args.timeout
        while time.monotonic() < deadline:
            sock.settimeout(max(0.1, deadline - time.monotonic()))
            try:
                packet, address = sock.recvfrom(2048)
            except socket.timeout:
                break
            try:
                peer = parse_discovery_beacon(packet)
            except (ValueError, KeyError, TypeError, json.JSONDecodeError):
                continue
            local_fp = fingerprint(raw_public(ensure_identity().public_key()))
            if peer["fingerprint"] == local_fp:
                continue
            peer["address"] = address[0]
            save_discovered_peer(peer)
            seen[peer["fingerprint"]] = peer
    if not seen:
        print("No ORBITA peers discovered on this LAN.")
        return 0
    for peer in sorted(seen.values(), key=lambda item: item["fingerprint"]):
        print(f'{peer["fingerprint"]}  {peer["address"]}:{peer["tcp_port"]}  {peer["node_name"]}')
    return 0


def cmd_peers(_: argparse.Namespace) -> int:
    peers = list_peers()
    if not peers:
        print("No discovered peers. Run: orbita discover")
        return 0
    for peer_fp, address, port, node_name, last_seen in peers:
        stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(last_seen))
        print(f"{peer_fp}  {address}:{port}  {node_name}  seen {stamp}")
    return 0


def cmd_send_to(args: argparse.Namespace) -> int:
    peer_fp = args.fingerprint.lower().replace(":", "")
    if len(peer_fp) != 64 or any(c not in "0123456789abcdef" for c in peer_fp):
        raise ValueError("Fingerprint must be 64 hexadecimal characters")
    peer = get_peer(peer_fp)
    if peer is None:
        raise ValueError("Peer not found. Run orbita discover first")
    _, address, port, _, _ = peer
    return cmd_send(argparse.Namespace(host=address, port=port, text=args.text))


def handle_connection(conn: socket.socket, identity: Ed25519PrivateKey) -> None:
    with conn:
        conn.settimeout(20)
        channel = SecureChannel(conn, identity, peer_fp="")
        channel.handshake(initiator=False, trusted_fingerprints=load_trusted())
        incoming = channel.receive()
        if incoming.get("type") != "message" or not isinstance(incoming.get("text"), str):
            raise ValueError("Unsupported payload")
        if len(incoming["text"].encode("utf-8")) > 256_000:
            raise ValueError("Message too large")
        message_id = incoming.get("id")
        if not isinstance(message_id, str) or not message_id or len(message_id) > 80:
            raise ValueError("Invalid message id")
        store_message(channel.peer_fp, "in", incoming["text"], message_id)
        channel.send({"type": "ack", "id": message_id, "stored": True})
        print(f"Stored message from {channel.peer_fp[:16]}…: {incoming['text']}")


def cmd_init(_: argparse.Namespace) -> int:
    key = ensure_identity()
    init_db()
    print(f"ORBITA node initialized: {APP_DIR}")
    print(f"Fingerprint: {fingerprint(raw_public(key.public_key()))}")
    return 0


def cmd_fingerprint(_: argparse.Namespace) -> int:
    key = ensure_identity()
    print(fingerprint(raw_public(key.public_key())))
    return 0


def cmd_history(args: argparse.Namespace) -> int:
    rows = list_messages(args.limit, args.peer)
    if not rows:
        print("No messages stored.")
        return 0
    for message_id, peer_fp, direction, body, created_at in reversed(rows):
        stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(created_at))
        arrow = "←" if direction == "in" else "→"
        print(f"[{stamp}] {arrow} {peer_fp[:16]}… {message_id}")
        print(body)
    return 0


def cmd_trust(args: argparse.Namespace) -> int:
    fp = args.fingerprint.lower().replace(":", "")
    if len(fp) != 64 or any(c not in "0123456789abcdef" for c in fp):
        raise ValueError("Fingerprint must be 64 hexadecimal characters")
    trusted = load_trusted()
    trusted.add(fp)
    save_trusted(trusted)
    print(f"Trusted peer added: {fp}")
    return 0


def cmd_listen(args: argparse.Namespace) -> int:
    identity = ensure_identity()
    init_db()
    with socket.socket(socket.AF_INET6 if ":" in args.host else socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((args.host, args.port))
        server.listen(32)
        print(f"ORBITA listening on {args.host}:{args.port}")
        import threading
        stop_event = threading.Event()
        advertiser = threading.Thread(target=discovery_sender,
                                      args=(args.port, stop_event),
                                      name="orbita-discovery", daemon=True)
        advertiser.start()
        try:
            with ThreadPoolExecutor(max_workers=32, thread_name_prefix="orbita-peer") as pool:
                while True:
                    conn, address = server.accept()
                    print(f"Connection from {address}")
                    pool.submit(_serve_peer, conn, identity)
        finally:
            stop_event.set()
            advertiser.join(timeout=4)


def _serve_peer(conn: socket.socket, identity: Ed25519PrivateKey) -> None:
    try:
        handle_connection(conn, identity)
    except Exception as exc:
        print(f"Rejected connection: {type(exc).__name__}: {exc}", file=sys.stderr)


def cmd_send(args: argparse.Namespace) -> int:
    if len(args.text.encode("utf-8")) > 256_000:
        raise ValueError("Message too large (maximum 256 KB)")
    identity = ensure_identity()
    init_db()
    with socket.create_connection((args.host, args.port), timeout=15) as sock:
        sock.settimeout(20)
        channel = SecureChannel(sock, identity, peer_fp="")
        channel.handshake(initiator=True, trusted_fingerprints=load_trusted())
        message_id = secrets.token_hex(16)
        channel.send({"type": "message", "id": message_id, "text": args.text})
        ack = channel.receive()
        if ack.get("type") != "ack" or ack.get("id") != message_id or ack.get("stored") is not True:
            raise RuntimeError("Peer did not confirm durable storage")
        store_message(channel.peer_fp, "out", args.text, message_id)
        print(f"Delivered and acknowledged by {channel.peer_fp[:16]}…")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="orbita", description="ORBITA Mesh Core")
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("init", help="create local identity and database")
    p.set_defaults(func=cmd_init)
    p = sub.add_parser("fingerprint", help="show local identity fingerprint")
    p.set_defaults(func=cmd_fingerprint)
    p = sub.add_parser("history", help="show locally stored messages")
    p.add_argument("--limit", type=int, default=50)
    p.add_argument("--peer", help="filter by full peer fingerprint")
    p.set_defaults(func=cmd_history)
    p = sub.add_parser("peers", help="list peers discovered on the local network")
    p.set_defaults(func=cmd_peers)
    p = sub.add_parser("send-to", help="send to a discovered peer by full fingerprint")
    p.add_argument("fingerprint")
    p.add_argument("--text", required=True)
    p.set_defaults(func=cmd_send_to)
    p = sub.add_parser("trust", help="trust a peer by verified fingerprint")
    p.add_argument("fingerprint")
    p.set_defaults(func=cmd_trust)
    p = sub.add_parser("discover", help="discover ORBITA peers on the local network")
    p.add_argument("--timeout", type=int, default=8)
    p.set_defaults(func=cmd_discover)
    p = sub.add_parser("listen", help="accept direct peer connections and advertise on LAN")
    p.add_argument("--host", default="0.0.0.0")
    p.add_argument("--port", type=int, default=47831)
    p.set_defaults(func=cmd_listen)
    p = sub.add_parser("send", help="send one encrypted message directly")
    p.add_argument("--host", required=True)
    p.add_argument("--port", type=int, default=47831)
    p.add_argument("--text", required=True)
    p.set_defaults(func=cmd_send)
    return parser


def main() -> None:
    args = build_parser().parse_args()
    try:
        raise SystemExit(args.func(args))
    except KeyboardInterrupt:
        raise SystemExit(130)
    except Exception as exc:
        print(f"ORBITA error: {type(exc).__name__}: {exc}", file=sys.stderr)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
