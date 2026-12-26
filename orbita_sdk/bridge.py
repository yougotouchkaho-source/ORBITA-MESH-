"""Localhost HTTP bridge for legacy apps that cannot embed the Python SDK.

Security note: bind to loopback only. A random bearer token is required for every
request. This bridge does not transparently intercept arbitrary application traffic.
"""
from __future__ import annotations

import asyncio
import hmac
import json
import secrets
from typing import Any

from .node import OrbitaNode, PeerAddress


class LocalBridge:
    def __init__(self, node: OrbitaNode, peer: PeerAddress, token: str | None = None):
        self.node = node
        self.peer = peer
        self.token = token or secrets.token_urlsafe(32)
        self._server: asyncio.AbstractServer | None = None

    async def start(self, port: int = 0) -> int:
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", port)
        return int(self._server.sockets[0].getsockname()[1])

    async def close(self) -> None:
        if self._server:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        try:
            header = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 3)
            if len(header) > 8192:
                raise ValueError("Headers too large")
            lines = header.decode("latin-1").split("\r\n")
            method, path, _ = lines[0].split(" ", 2)
            headers = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()
            if method != "POST" or path != "/v1/send":
                await self._reply(writer, 404, {"error": "not_found"})
                return
            supplied = headers.get("authorization", "")
            if not hmac.compare_digest(supplied, "Bearer " + self.token):
                await self._reply(writer, 401, {"error": "unauthorized"})
                return
            length = int(headers.get("content-length", "-1"))
            if not 0 <= length <= 65536:
                await self._reply(writer, 413, {"error": "invalid_body_size"})
                return
            payload = json.loads((await reader.readexactly(length)).decode("utf-8"))
            if not isinstance(payload, dict) or not isinstance(payload.get("topic"), str):
                await self._reply(writer, 400, {"error": "expected topic and payload"})
                return
            body = payload.get("payload", {})
            if not isinstance(body, dict):
                await self._reply(writer, 400, {"error": "payload_must_be_object"})
                return
            await self.node.send(self.peer, payload["topic"], body)
            await self._reply(writer, 200, {"sent": True})
        except Exception as exc:
            try:
                await self._reply(writer, 400, {"error": str(exc)[:200]})
            except Exception:
                pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    @staticmethod
    async def _reply(writer, status: int, value: dict[str, Any]):
        body = json.dumps(value, separators=(",", ":")).encode()
        phrase = {200: "OK", 400: "Bad Request", 401: "Unauthorized",
                  404: "Not Found", 413: "Payload Too Large"}.get(status, "Error")
        writer.write(
            f"HTTP/1.1 {status} {phrase}\r\nContent-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode() + body
        )
        await writer.drain()
