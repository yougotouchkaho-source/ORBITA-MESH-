from __future__ import annotations

import base64
import hashlib
import json
import time
import uuid
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

PROTOCOL = "orbita-p2p/0.2"
MAX_MESSAGE_BYTES = 4 * 1024 * 1024
MAX_CLOCK_SKEW_SECONDS = 300


class ProtocolError(ValueError):
    pass


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(value: str) -> bytes:
    try:
        return base64.b64decode(value.encode("ascii"), validate=True)
    except Exception as exc:
        raise ProtocolError("Invalid base64 field") from exc


def canonical_json(value: dict[str, Any]) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


@dataclass(frozen=True)
class OrbitaMessage:
    message_id: str
    sender: str
    sender_key: bytes
    app_id: str
    topic: str
    created_at: int
    payload: dict[str, Any]

    @classmethod
    def create(cls, identity: Any, app_id: str, topic: str,
               payload: dict[str, Any]) -> tuple["OrbitaMessage", bytes]:
        if not app_id or len(app_id) > 128 or not topic or len(topic) > 256:
            raise ProtocolError("app_id and topic must be non-empty and bounded")
        if not isinstance(payload, dict):
            raise ProtocolError("payload must be a JSON object")
        body = {
            "protocol": PROTOCOL,
            "message_id": str(uuid.uuid4()),
            "sender": identity.fingerprint,
            "sender_key": _b64(identity.public_key),
            "app_id": app_id,
            "topic": topic,
            "created_at": int(time.time()),
            "payload": payload,
        }
        encoded = canonical_json(body)
        if len(encoded) > MAX_MESSAGE_BYTES:
            raise ProtocolError("Message exceeds maximum size")
        envelope = {"body": body, "signature": _b64(identity.sign(encoded))}
        wire = canonical_json(envelope)
        if len(wire) > MAX_MESSAGE_BYTES:
            raise ProtocolError("Signed message exceeds maximum wire size")
        return cls(body["message_id"], body["sender"], identity.public_key,
                   app_id, topic, body["created_at"], payload), wire

    @classmethod
    def verify(cls, encoded: bytes, trusted_fingerprints: set[str],
               now: int | None = None) -> "OrbitaMessage":
        if len(encoded) > MAX_MESSAGE_BYTES:
            raise ProtocolError("Message exceeds maximum size")
        try:
            envelope = json.loads(encoded.decode("utf-8"))
            body, signature = envelope["body"], _unb64(envelope["signature"])
            if set(envelope) != {"body", "signature"} or not isinstance(body, dict):
                raise ProtocolError("Malformed envelope")
            required = {"protocol", "message_id", "sender", "sender_key",
                        "app_id", "topic", "created_at", "payload"}
            if set(body) != required or body["protocol"] != PROTOCOL:
                raise ProtocolError("Unsupported or malformed protocol message")
            public_key = _unb64(body["sender_key"])
            fingerprint = hashlib.sha256(public_key).hexdigest()
            if fingerprint != body["sender"]:
                raise ProtocolError("Sender fingerprint mismatch")
            if fingerprint not in trusted_fingerprints:
                raise PermissionError("Sender is not trusted")
            if not isinstance(body["payload"], dict):
                raise ProtocolError("Payload must be an object")
            if not isinstance(body["created_at"], int):
                raise ProtocolError("Invalid timestamp")
            current = int(time.time() if now is None else now)
            if abs(current - body["created_at"]) > MAX_CLOCK_SKEW_SECONDS:
                raise ProtocolError("Message timestamp outside accepted window")
            Ed25519PublicKey.from_public_bytes(public_key).verify(
                signature, canonical_json(body)
            )
            if not isinstance(body["message_id"], str) or len(body["message_id"]) > 80:
                raise ProtocolError("Invalid message id")
            if not isinstance(body["app_id"], str) or not isinstance(body["topic"], str):
                raise ProtocolError("Invalid routing fields")
            return cls(body["message_id"], fingerprint, public_key, body["app_id"],
                       body["topic"], body["created_at"], body["payload"])
        except PermissionError:
            raise
        except InvalidSignature as exc:
            raise ProtocolError("Message signature verification failed") from exc
        except ProtocolError:
            raise
        except Exception as exc:
            raise ProtocolError("Malformed message envelope") from exc
