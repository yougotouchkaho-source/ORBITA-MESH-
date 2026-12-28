from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import socket
import sqlite3
import struct
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .identity import NodeIdentity
from .protocol import ProtocolError, canonical_json

DISCOVERY_PROTOCOL = "orbita-discovery/1"
MULTICAST_GROUP = "239.192.77.77"
MULTICAST_PORT = 47777
MAX_DATAGRAM = 4096
MAX_ANNOUNCEMENT_AGE = 180


@dataclass(frozen=True)
class DiscoveredPeer:
    fingerprint: str
    public_key: bytes
    host: str
    port: int
    app_id: str
    last_seen: int


class PeerBook:
    """Persistent local peer directory. Discovery never implies trust."""

    def __init__(self, path: str | Path):
        target = Path(path).expanduser()
        target.parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(str(target), timeout=5)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA foreign_keys=ON")
        self._db.execute("""
            CREATE TABLE IF NOT EXISTS peers (
                fingerprint TEXT PRIMARY KEY,
                public_key BLOB NOT NULL,
                host TEXT NOT NULL,
                port INTEGER NOT NULL,
                app_id TEXT NOT NULL,
                last_seen INTEGER NOT NULL,
                last_nonce TEXT NOT NULL
            )
        """)
        self._db.commit()

    def upsert(self, peer: DiscoveredPeer, nonce: str) -> bool:
        if len(peer.fingerprint) != 64 or hashlib.sha256(peer.public_key).hexdigest() != peer.fingerprint:
            raise ProtocolError("Peer identity fingerprint mismatch")
        if not peer.host or len(peer.host) > 255 or not 1 <= peer.port <= 65535:
            raise ProtocolError("Invalid peer network address")
        if not peer.app_id or len(peer.app_id) > 128:
            raise ProtocolError("Invalid peer application ID")
        current = self._db.execute(
            "SELECT last_nonce, last_seen FROM peers WHERE fingerprint=?", (peer.fingerprint,)
        ).fetchone()
        if current and (current[0] == nonce or peer.last_seen < current[1]):
            return False
        self._db.execute("""
            INSERT INTO peers(fingerprint, public_key, host, port, app_id, last_seen, last_nonce)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(fingerprint) DO UPDATE SET
                public_key=excluded.public_key, host=excluded.host,
                port=excluded.port, app_id=excluded.app_id,
                last_seen=excluded.last_seen, last_nonce=excluded.last_nonce
        """, (peer.fingerprint, peer.public_key, peer.host, peer.port,
              peer.app_id, peer.last_seen, nonce))
        self._db.commit()
        return True

    def get(self, fingerprint: str) -> DiscoveredPeer | None:
        row = self._db.execute(
            "SELECT fingerprint, public_key, host, port, app_id, last_seen "
            "FROM peers WHERE fingerprint=?", (fingerprint,)
        ).fetchone()
        return DiscoveredPeer(*row) if row else None

    def list(self, max_age_seconds: int | None = None) -> list[DiscoveredPeer]:
        if max_age_seconds is None:
            rows = self._db.execute(
                "SELECT fingerprint, public_key, host, port, app_id, last_seen "
                "FROM peers ORDER BY last_seen DESC"
            ).fetchall()
        else:
            cutoff = int(time.time()) - max(0, max_age_seconds)
            rows = self._db.execute(
                "SELECT fingerprint, public_key, host, port, app_id, last_seen "
                "FROM peers WHERE last_seen >= ? ORDER BY last_seen DESC", (cutoff,)
            ).fetchall()
        return [DiscoveredPeer(*row) for row in rows]

    def close(self) -> None:
        self._db.close()


def create_announcement(identity: NodeIdentity, app_id: str, port: int) -> bytes:
    if not app_id or len(app_id) > 128 or not 1 <= port <= 65535:
        raise ValueError("Invalid application ID or listening port")
    body = {
        "protocol": DISCOVERY_PROTOCOL,
        "fingerprint": identity.fingerprint,
        "identity_key": base64.b64encode(identity.public_key).decode("ascii"),
        "app_id": app_id,
        "port": port,
        "created_at": int(time.time()),
        "nonce": base64.b64encode(os.urandom(18)).decode("ascii"),
    }
    encoded = canonical_json(body)
    packet = canonical_json({
        "body": body,
        "signature": base64.b64encode(identity.sign(encoded)).decode("ascii"),
    })
    if len(packet) > MAX_DATAGRAM:
        raise ProtocolError("Discovery announcement exceeds datagram limit")
    return packet


def verify_announcement(packet: bytes, source_host: str,
                        now: int | None = None) -> tuple[DiscoveredPeer, str]:
    if len(packet) > MAX_DATAGRAM:
        raise ProtocolError("Discovery datagram too large")
    try:
        envelope = json.loads(packet.decode("utf-8"))
        body = envelope["body"]
        if set(envelope) != {"body", "signature"} or not isinstance(body, dict):
            raise ProtocolError("Malformed discovery envelope")
        required = {"protocol", "fingerprint", "identity_key", "app_id",
                    "port", "created_at", "nonce"}
        if set(body) != required or body["protocol"] != DISCOVERY_PROTOCOL:
            raise ProtocolError("Unsupported discovery protocol")
        public_key = base64.b64decode(body["identity_key"], validate=True)
        fingerprint = hashlib.sha256(public_key).hexdigest()
        if fingerprint != body["fingerprint"]:
            raise ProtocolError("Discovery identity fingerprint mismatch")
        if not isinstance(body["port"], int) or not 1 <= body["port"] <= 65535:
            raise ProtocolError("Invalid advertised port")
        if not isinstance(body["app_id"], str) or not 1 <= len(body["app_id"]) <= 128:
            raise ProtocolError("Invalid application ID")
        if not isinstance(body["created_at"], int):
            raise ProtocolError("Invalid announcement timestamp")
        current = int(time.time() if now is None else now)
        if abs(current - body["created_at"]) > MAX_ANNOUNCEMENT_AGE:
            raise ProtocolError("Stale discovery announcement")
        nonce = body["nonce"]
        if not isinstance(nonce, str) or not 8 <= len(nonce) <= 128:
            raise ProtocolError("Invalid discovery nonce")
        signature = base64.b64decode(envelope["signature"], validate=True)
        Ed25519PublicKey.from_public_bytes(public_key).verify(
            signature, canonical_json(body)
        )
        peer = DiscoveredPeer(
            fingerprint=fingerprint,
            public_key=public_key,
            host=source_host,
            port=body["port"],
            app_id=body["app_id"],
            last_seen=body["created_at"],
        )
        return peer, nonce
    except InvalidSignature as exc:
        raise ProtocolError("Discovery signature verification failed") from exc
    except ProtocolError:
        raise
    except Exception as exc:
        raise ProtocolError("Malformed discovery announcement") from exc


class _DiscoveryProtocol(asyncio.DatagramProtocol):
    def __init__(self, owner: "LocalDiscovery"):
        self.owner = owner

    def connection_made(self, transport):
        self.owner._transport = transport

    def datagram_received(self, data: bytes, addr):
        self.owner._receive(data, addr[0])

    def error_received(self, exc):
        self.owner.last_error = str(exc)


class LocalDiscovery:
    """Signed IPv4 multicast discovery for peers on the same LAN only."""

    def __init__(self, identity: NodeIdentity, app_id: str, listen_port: int,
                 peer_book: PeerBook, interval: float = 15.0,
                 on_peer: Callable[[DiscoveredPeer], None] | None = None):
        if not app_id or len(app_id) > 128:
            raise ValueError("app_id must contain 1..128 characters")
        if not 1 <= listen_port <= 65535:
            raise ValueError("listen_port must be between 1 and 65535")
        if interval < 3:
            raise ValueError("announcement interval must be at least 3 seconds")
        self.identity = identity
        self.app_id = app_id
        self.listen_port = listen_port
        self.peer_book = peer_book
        self.interval = interval
        self.on_peer = on_peer
        self._transport = None
        self._task: asyncio.Task | None = None
        self.last_error: str | None = None

    async def start(self) -> None:
        if self._transport is not None:
            raise RuntimeError("Discovery is already running")
        loop = asyncio.get_running_loop()
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 1)
            sock.bind(("", MULTICAST_PORT))
            membership = struct.pack("4s4s", socket.inet_aton(MULTICAST_GROUP),
                                     socket.inet_aton("0.0.0.0"))
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, membership)
            sock.setblocking(False)
            await loop.create_datagram_endpoint(
                lambda: _DiscoveryProtocol(self), sock=sock
            )
        except Exception:
            sock.close()
            raise
        self._task = asyncio.create_task(self._announce_loop())

    async def _announce_loop(self) -> None:
        while self._transport is not None:
            try:
                packet = create_announcement(self.identity, self.app_id, self.listen_port)
                self._transport.sendto(packet, (MULTICAST_GROUP, MULTICAST_PORT))
            except Exception as exc:
                self.last_error = str(exc)
            await asyncio.sleep(self.interval)

    def _receive(self, packet: bytes, source_host: str) -> None:
        try:
            peer, nonce = verify_announcement(packet, source_host)
            if peer.fingerprint == self.identity.fingerprint:
                return
            if self.peer_book.upsert(peer, nonce) and self.on_peer is not None:
                self.on_peer(peer)
        except Exception as exc:
            self.last_error = str(exc)

    async def close(self) -> None:
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None
        if self._transport is not None:
            self._transport.close()
            self._transport = None
