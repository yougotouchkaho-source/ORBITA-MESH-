from __future__ import annotations

import asyncio
import json
import struct
import time
from dataclasses import dataclass
from typing import Any, Awaitable, Callable

from .identity import NodeIdentity
from .protocol import MAX_MESSAGE_BYTES, OrbitaMessage, ProtocolError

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

    This first SDK transport requires reachable peer addresses. NAT traversal,
    IPv6 candidate exchange and optional community relays are future transports.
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
        self._server = await asyncio.start_server(self._accept, host, port, limit=MAX_FRAME + 4)
        return int(self._server.sockets[0].getsockname()[1])

    async def close(self) -> None:
        self._closed = True
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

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
            await _write_frame(writer, b'{"accepted":true}')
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
        _, encoded = OrbitaMessage.create(self.identity, self.app_id, topic, payload)
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(peer.host, peer.port), timeout=timeout
        )
        try:
            await asyncio.wait_for(_write_frame(writer, encoded), timeout=timeout)
            response = json.loads(await asyncio.wait_for(_read_frame(reader), timeout=timeout))
            if response.get("accepted") is not True:
                raise ProtocolError(response.get("error", "Peer rejected message"))
        finally:
            writer.close()
            await writer.wait_closed()
