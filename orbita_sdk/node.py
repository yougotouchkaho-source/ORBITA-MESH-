from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import struct
import time
from dataclasses import dataclass
from typing import Any, Awaitable, Callable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .identity import NodeIdentity
from .protocol import MAX_MESSAGE_BYTES, OrbitaMessage, ProtocolError, canonical_json

MAX_FRAME = MAX_MESSAGE_BYTES
Handler = Callable[[OrbitaMessage], Any | Awaitable[Any]]


@dataclass(frozen=True)
class PeerAddress:
    host: str
    port: int
    fingerprint: str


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


class OrbitaNode:
    """Application-facing direct TCP P2P node.

    This prototype requires reachable peer addresses. Messages and acknowledgments
    are signed, but transport confidentiality and NAT traversal are not implemented.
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

    def _make_ack(self, message_id: str) -> bytes:
        body = {
            "protocol": "orbita-ack/0.2",
            "accepted": True,
            "message_id": message_id,
            "receiver": self.fingerprint,
            "receiver_key": base64.b64encode(self.identity.public_key).decode("ascii"),
            "created_at": int(time.time()),
        }
        return canonical_json({
            "body": body,
            "signature": base64.b64encode(
                self.identity.sign(canonical_json(body))
            ).decode("ascii"),
        })

    @staticmethod
    def _verify_ack(encoded: bytes, expected_fingerprint: str,
                    expected_message_id: str) -> None:
        try:
            envelope = json.loads(encoded.decode("utf-8"))
            body = envelope["body"]
            if set(envelope) != {"body", "signature"} or not isinstance(body, dict):
                raise ProtocolError("Malformed acknowledgment")
            if body.get("protocol") != "orbita-ack/0.2" or body.get("accepted") is not True:
                raise ProtocolError("Peer did not accept the message")
            if body.get("message_id") != expected_message_id:
                raise ProtocolError("Acknowledgment message ID mismatch")
            public_key = base64.b64decode(body["receiver_key"], validate=True)
            actual_fingerprint = hashlib.sha256(public_key).hexdigest()
            if actual_fingerprint != expected_fingerprint or body.get("receiver") != expected_fingerprint:
                raise ProtocolError("Acknowledgment came from an unexpected peer")
            signature = base64.b64decode(envelope["signature"], validate=True)
            Ed25519PublicKey.from_public_bytes(public_key).verify(
                signature, canonical_json(body)
            )
        except InvalidSignature as exc:
            raise ProtocolError("Peer acknowledgment signature is invalid") from exc
        except ProtocolError:
            raise
        except Exception as exc:
            raise ProtocolError("Malformed peer acknowledgment") from exc

    async def _accept(self, reader: asyncio.StreamReader,
                      writer: asyncio.StreamWriter) -> None:
        try:
            encoded = await asyncio.wait_for(_read_frame(reader), timeout=15)
            message = OrbitaMessage.verify(encoded, self.trusted_peers)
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
            await _write_frame(writer, self._make_ack(message.message_id))
        except Exception as exc:
            try:
                await _write_frame(writer, json.dumps(
                    {"accepted": False, "error": str(exc)[:240]},
                    separators=(",", ":")).encode())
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
            asyncio.open_connection(peer.host, peer.port), timeout=timeout
        )
        try:
            await asyncio.wait_for(_write_frame(writer, encoded), timeout=timeout)
            response = await asyncio.wait_for(_read_frame(reader), timeout=timeout)
            self._verify_ack(response, peer.fingerprint, message.message_id)
        finally:
            writer.close()
            await writer.wait_closed()
