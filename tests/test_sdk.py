import json
import tempfile
import unittest
from pathlib import Path

from orbita_sdk.identity import NodeIdentity
from orbita_sdk.protocol import OrbitaMessage, ProtocolError


class SdkIdentityTests(unittest.TestCase):
    def test_identity_persists(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "node.key"
            a = NodeIdentity.load_or_create(path)
            b = NodeIdentity.load_or_create(path)
            self.assertEqual(a.fingerprint, b.fingerprint)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_signed_message_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            identity = NodeIdentity.load_or_create(Path(tmp) / "node.key")
            original, wire = OrbitaMessage.create(
                identity, "org.example.app", "game.state", {"score": 42}
            )
            decoded = OrbitaMessage.verify(wire, {identity.fingerprint})
            self.assertEqual(decoded.message_id, original.message_id)
            self.assertEqual(decoded.payload, {"score": 42})

    def test_untrusted_sender_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            identity = NodeIdentity.load_or_create(Path(tmp) / "node.key")
            _, wire = OrbitaMessage.create(identity, "app", "topic", {"x": 1})
            with self.assertRaises(PermissionError):
                OrbitaMessage.verify(wire, set())

    def test_tampering_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            identity = NodeIdentity.load_or_create(Path(tmp) / "node.key")
            _, wire = OrbitaMessage.create(identity, "app", "topic", {"x": 1})
            envelope = json.loads(wire)
            envelope["body"]["payload"]["x"] = 2
            with self.assertRaises(ProtocolError):
                OrbitaMessage.verify(json.dumps(envelope).encode(), {identity.fingerprint})


if __name__ == "__main__":
    unittest.main()
