import asyncio
import json
import tempfile
import unittest
from pathlib import Path

from orbita_sdk.identity import NodeIdentity
from orbita_sdk.node import OrbitaNode, PeerAddress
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


class SdkTransportTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.left_identity = NodeIdentity.load_or_create(root / "left.key")
        self.right_identity = NodeIdentity.load_or_create(root / "right.key")
        self.left = OrbitaNode(self.left_identity, "org.example.left")
        self.right = OrbitaNode(self.right_identity, "org.example.right")
        self.left.trust(self.right.fingerprint)
        self.right.trust(self.left.fingerprint)

    async def asyncTearDown(self):
        await self.left.close()
        await self.right.close()
        self.tmp.cleanup()

    async def test_direct_tcp_topic_delivery(self):
        received = asyncio.Event()
        result = {}

        def on_event(message):
            result["topic"] = message.topic
            result["payload"] = message.payload
            received.set()

        self.right.subscribe("game.state", on_event)
        port = await self.right.start("127.0.0.1", 0)
        peer = PeerAddress("127.0.0.1", port, self.right.fingerprint)
        await self.left.send(peer, "game.state", {"score": 9001})
        await asyncio.wait_for(received.wait(), timeout=2)
        self.assertEqual(result, {"topic": "game.state", "payload": {"score": 9001}})


if __name__ == "__main__":
    unittest.main()
