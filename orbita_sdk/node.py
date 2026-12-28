from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import secrets
import struct
import time
from dataclasses import dataclass
from typing import Any, Awaitable, Callable

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .identity import NodeIdentity
from .protocol import MAX_MESSAGE_BYTES, OrbitaMessage, ProtocolError, canonical_json

MAX_FRAME = MAX_MESSAGE_BYTES + 512
HANDSHAKE_PROTOCOL = "orbita-session/1"
HANDSHAKE_SKEW = 180
Handler = Callable[[OrbitaMessage], Any | Awaitable[Any]]


@dataclass(frozen=True)
class PeerAddress:
    host: str
    port: int
    fingerprint: str


@dataclass
class _Session:
    send_cipher: AESGCM
    receive_cipher: AESGCM
    aad: bytes

    def encrypt(self, plaintext: bytes) -> bytes:
        nonce = os.urandom(12)
        return nonce + self.send_cipher.encrypt(nonce, plaintext, self.aad)

    def decrypt(self, frame: bytes) -> bytes:
        if len(frame) < 29:
            raise ProtocolError("Encrypted frame is too short")
        try:
            return self.receive_cipher.decrypt(frame[:12], frame[12:], self.aad)
        except InvalidTag as exc:
            raise ProtocolError("Encrypted frame authentication failed") from exc


async def _read_frame(reader: asyncio.StreamReader) -> bytes:
    header = await reader.readexactly(4)
    size = struct.unpack("!I", header)[0]
    if size < 1 or size > MAX_FRAME:
        raise ProtocolError("Invalid frame size")
    return await reader.readexactly(size)


async def _write_frame(writer: asyncio.StreamWriter, payload: bytes) -> None:
    if not payload or len(payload) > MAX_FRAME:
        raise ProtocolError("Invalid outgoing frame size")
    writer.write(struct.pack("!I", len(payload)) + payload)
    await writer.drain()


def _b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _unb64(value: str) -> bytes:
    try:
        return base64.b64decode(value.encode("ascii"), validate=True)
    except Exception as exc:
        raise ProtocolError("Invalid handshake encoding") from exc


def _raw_x25519_public(key: X25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )


def _verify_signed_hello(encoded: bytes, expected_role: str | None = None) -> dict[str, Any]:
    try:
        envelope = json.loads(encoded.decode("utf-8"))
        body = envelope["body"]
        if set(envelope) != {"body", "signature"} or not isinstance(body, dict):
            raise ProtocolError("Malformed handshake envelope")
        required = {"protocol", "role", "fingerprint", "identity_key",
                    "ephemeral_key", "nonce", "created_at"}
        if body.get("role") == "responder":
            required.add("initiator_hash")
        if set(body) != required or body["protocol"] != HANDSHAKE_PROTOCOL:
            raise ProtocolError("Unsupported handshake protocol")
        if expected_role is not None and body["role"] != expected_role:
            raise ProtocolError("Unexpected handshake role")
        public_key = _unb64(body["identity_key"])
        fingerprint = hashlib.sha256(public_key).hexdigest()
        if fingerprint != body["fingerprint"]:
            raise ProtocolError("Handshake identity fingerprint mismatch")
        if not isinstance(body["created_at"], int):
            raise ProtocolError("Invalid handshake timestamp")
        if abs(int(time.time()) - body["created_at"]) > HANDSHAKE_SKEW:
            raise ProtocolError("Handshake timestamp outside accepted window")
        ephemeral = _unb64(body["ephemeral_key"])
        nonce = _unb64(body["nonce"])
        if len(ephemeral) != 32 or len(nonce) != 32:
            raise ProtocolError("Invalid ephemeral key or nonce length")
        signature = _unb64(envelope["signature"])
        Ed25519PublicKey.from_public_bytes(public_key).verify(
            signature, canonical_json(body)
        )
        return body
    except InvalidSignature as exc:
        raise ProtocolError("Handshake signature verification failed") from exc
    except ProtocolError:
        raise
    except Exception as exc:
        raise ProtocolError("Malformed signed handshake") from exc


def _make_hello(identity: NodeIdentity, role: str,
                ephemeral: X25519PrivateKey,
                initiator_hash: str | None = None) -> tuple[dict[str, Any], bytes]:
    body = {
        "protocol": HANDSHAKE_PROTOCOL,
        "role": role,
        "fingerprint": identity.fingerprint,
        "identity_key": _b64(identity.public_key),
        "ephemeral_key": _b64(_raw_x25519_public(ephemeral)),
        "nonce": _b64(os.urandom(32)),
        "created_at": int(time.time()),
    }
    if initiator_hash is not None:
        body["initiator_hash"] = initiator_hash
    encoded = canonical_json(body)
    envelope = {"body": body, "signature": _b64(identity.sign(encoded))}
    return body, canonical_json(envelope)


def _derive_session(local_ephemeral: X25519PrivateKey, remote_ephemeral: bytes,
                    initiator_body: dict[str, Any], responder_body: dict[str, Any],
                    initiator: bool) -> _Session:
    shared = local_ephemeral.exchange(X25519PublicKey.from_public_bytes(remote_ephemeral))
    transcript = canonical_json(initiator_body) + canonical_json(responder_body)
    transcript_hash = hashlib.sha256(transcript).digest()
    material = HKDF(
        algorithm=hashes.SHA256(), length=64, salt=transcript_hash,
        info=b"ORBITA P2P session keys v1"
    ).derive(shared)
    first, second = material[:32], material[32:]
    send_key, receive_key = (first, second) if initiator else (second, first)
    return _Session(AESGCM(send_key), AESGCM(receive_key), transcript_hash)


class OrbitaNode:
    """Direct P2P node with signed ephemeral handshake and AES-256-GCM sessions.

    Direct reachability is still required: NAT traversal, global discovery and
    relays are separate transports and are not implemented by this TCP backend.
    """

    def __init__(self, identity: NodeIdentity, app_id: str,
                 trusted_peers: set[str] | None = None):
        if not app_id or len(app_id) > 128:
            raise ValueError("app_id must contain 1..128 characters")
        self.identity = identity
        self.app_id = app_id
        self.trusted_peers = set(trusted_peers or ())
        self._handlers: dict[str, list[Handler]] = {}
        self._seen: dict[str, float] = {}
        self._seen_handshakes: set[str] = set()
        self._server: asyncio.AbstractServer | None = None
        self._closed = False

    @property
    def fingerprint(self) -> str:
        return self.identity.fingerprint

    def trust(self, fingerprint: str) -> None:
        if len(fingerprint) != 64 or any(c not in "0123456789abcdef" for c in fingerprint):
            raise ValueError("Expected a 64-character lowercase SHA-256 fingerprint")
        self.trusted_peers.add(fingerprint)

    def subscribe(self, topic: str, handler: Handler) -> None:
        if not topic or len(topic) > 256:
            raise ValueError("topic must contain 1..256 characters")
        self._handlers.setdefault(topic, []).append(handler)

    async def start(self, host: str = "0.0.0.0", port: int = 0) -> int:
        if self._server is not None:
            raise RuntimeError("Node is already running")
        self._closed = False
        self._server = await asyncio.start_server(
            self._accept, host, port, limit=MAX_FRAME + 4
        )
        return int(self._server.sockets[0].getsockname()[1])

    async def close(self) -> None:
        self._closed = True
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def _server_handshake(self, reader: asyncio.StreamReader,
                                writer: asyncio.StreamWriter) -> _Session:
        client_encoded = await asyncio.wait_for(_read_frame(reader), timeout=10)
        client_body = _verify_signed_hello(client_encoded, "initiator")
        fingerprint = client_body["fingerprint"]
        if fingerprint not in self.trusted_peers:
            raise PermissionError("Initiator identity is not trusted")
        nonce_id = client_body["nonce"]
        if nonce_id in self._seen_handshakes:
            raise ProtocolError("Replayed handshake nonce")
        self._seen_handshakes.add(nonce_id)
        if len(self._seen_handshakes) > 20000:
            self._seen_handshakes = set(list(self._seen_handshakes)[-10000:])

        ephemeral = X25519PrivateKey.generate()
        server_body, server_encoded = _make_hello(
            self.identity, "responder", ephemeral,
            hashlib.sha256(canonical_json(client_body)).hexdigest()
        )
        await asyncio.wait_for(_write_frame(writer, server_encoded), timeout=10)
        return _derive_session(
            ephemeral, _unb64(client_body["ephemeral_key"]),
            client_body, server_body, initiator=False
        )

    async def _client_handshake(self, reader: asyncio.StreamReader,
                                writer: asyncio.StreamWriter,
                                expected_fingerprint: str) -> _Session:
        ephemeral = X25519PrivateKey.generate()
        client_body, client_encoded = _make_hello(self.identity, "initiator", ephemeral)
        await asyncio.wait_for(_write_frame(writer, client_encoded), timeout=10)
        server_encoded = await asyncio.wait_for(_read_frame(reader), timeout=10)
        server_body = _verify_signed_hello(server_encoded, "responder")
        if server_body["fingerprint"] != expected_fingerprint:
            raise ProtocolError("Handshake responder is not the expected peer")
        expected_initiator_hash = hashlib.sha256(canonical_json(client_body)).hexdigest()
        if server_body.get("initiator_hash") != expected_initiator_hash:
            raise ProtocolError("Handshake transcript binding failed")
        return _derive_session(
            ephemeral, _unb64(server_body["ephemeral_key"]),
            client_body, server_body, initiator=True
        )

    async def _accept(self, reader: asyncio.StreamReader,
                      writer: asyncio.StreamWriter) -> None:
        session: _Session | None = None
        try:
            session = await self._server_handshake(reader, writer)
            encrypted = await asyncio.wait_for(_read_frame(reader), timeout=15)
            message = OrbitaMessage.verify(session.decrypt(encrypted), self.trusted_peers)
            if message.sender == self.fingerprint:
                raise ProtocolError("Self-originated loopback rejected")
            if message.message_id in self._seen:
                raise ProtocolError("Duplicate message rejected")
            self._seen[message.message_id] = time.time()
            if len(self._seen) > 10000:
                cutoff = time.time() - 600
                self._seen = {k: v for k, v in self._seen.items() if v >= cutoff}
            for handler in self._handlers.get(message.topic, ()):
                result = handler(message)
                if asyncio.iscoroutine(result):
                    await result
            ack = canonical_json({
                "accepted": True, "message_id": message.message_id,
                "receiver": self.fingerprint,
            })
            await _write_frame(writer, session.encrypt(ack))
        except Exception as exc:
            try:
                error = canonical_json({"accepted": False, "error": str(exc)[:240]})
                response = session.encrypt(error) if session is not None else error
                await _write_frame(writer, response)
            except Exception:
                pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def send(self, peer: PeerAddress, topic: str,
                   payload: dict[str, Any], timeout: float = 10.0) -> None:
        if self._closed:
            raise RuntimeError("Node is closed")
        if peer.fingerprint not in self.trusted_peers:
            raise PermissionError("Peer fingerprint is not trusted")
        message, encoded = OrbitaMessage.create(self.identity, self.app_id, topic, payload)
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(peer.host, peer.port, limit=MAX_FRAME + 4),
            timeout=timeout
        )
        try:
            session = await asyncio.wait_for(
                self._client_handshake(reader, writer, peer.fingerprint), timeout=timeout
            )
            await asyncio.wait_for(
                _write_frame(writer, session.encrypt(encoded)), timeout=timeout
            )
            response = await asyncio.wait_for(_read_frame(reader), timeout=timeout)
            try:
                ack = json.loads(session.decrypt(response).decode("utf-8"))
            except (ProtocolError, UnicodeDecodeError, json.JSONDecodeError):
                raise ProtocolError("Peer returned an invalid encrypted acknowledgment")
            if (ack.get("accepted") is not True
                    or ack.get("message_id") != message.message_id
                    or ack.get("receiver") != peer.fingerprint):
                raise ProtocolError("Peer acknowledgment does not match this delivery")
        finally:
            writer.close()
            await writer.wait_closed()
