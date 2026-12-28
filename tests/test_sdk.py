import asyncio
import json
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from orbita_sdk.identity import NodeIdentity
from orbita_sdk.node import OrbitaNode, PeerAddress, _Session
from orbita_sdk.protocol import OrbitaMessage, ProtocolError
from orbita_sdk.discovery import (
    DiscoveredPeer, PeerBook, create_announcement, verify_announcement,
)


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


class SdkSessionTests(unittest.TestCase):
    def test_aead_round_trip_and_ciphertext_hides_plaintext(self):
        forward, reverse, aad = b"f" * 32, b"r" * 32, b"handshake transcript"
        sender = _Session(AESGCM(forward), AESGCM(reverse), aad)
        receiver = _Session(AESGCM(reverse), AESGCM(forward), aad)
        plaintext = b"private application event"
        frame = sender.encrypt(plaintext)
        self.assertNotIn(plaintext, frame)
        self.assertEqual(receiver.decrypt(frame), plaintext)

    def test_aead_rejects_modified_ciphertext(self):
        key = b"k" * 32
        session = _Session(AESGCM(key), AESGCM(key), b"transcript")
        frame = bytearray(session.encrypt(b"authenticated payload"))
        frame[-1] ^= 1
        with self.assertRaises(ProtocolError):
            session.decrypt(bytes(frame))


class SdkDiscoveryTests(unittest.TestCase):
    def test_signed_announcement_verifies_and_uses_packet_source_address(self):
        with tempfile.TemporaryDirectory() as tmp:
            identity = NodeIdentity.load_or_create(Path(tmp) / "node.key")
            packet = create_announcement(identity, "com.example.game", 48123)
            peer, nonce = verify_announcement(packet, "192.0.2.10")
            self.assertEqual(peer.fingerprint, identity.fingerprint)
            self.assertEqual(peer.host, "192.0.2.10")
            self.assertEqual(peer.port, 48123)
            self.assertTrue(nonce)

    def test_tampered_announcement_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            identity = NodeIdentity.load_or_create(Path(tmp) / "node.key")
            packet = create_announcement(identity, "com.example.game", 48123)
            envelope = json.loads(packet)
            envelope["body"]["port"] = 48124
            with self.assertRaises(ProtocolError):
                verify_announcement(json.dumps(envelope).encode(), "192.0.2.10")

    def test_stale_announcement_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            identity = NodeIdentity.load_or_create(Path(tmp) / "node.key")
            packet = create_announcement(identity, "com.example.game", 48123)
            with self.assertRaises(ProtocolError):
                verify_announcement(packet, "192.0.2.10", now=10**10)

    def test_peer_book_persists_and_deduplicates_nonce(self):
        with tempfile.TemporaryDirectory() as tmp:
            identity = NodeIdentity.load_or_create(Path(tmp) / "node.key")
            packet = create_announcement(identity, "com.example.game", 48123)
            peer, nonce = verify_announcement(packet, "192.0.2.10")
            book = PeerBook(Path(tmp) / "peers.sqlite3")
            self.assertTrue(book.upsert(peer, nonce))
            self.assertFalse(book.upsert(peer, nonce))
            stored = book.get(identity.fingerprint)
            self.assertEqual(stored, peer)
            self.assertEqual(book.list()[0], peer)
            book.close()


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

    async def test_direct_tcp_encrypted_topic_delivery(self):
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

    async def test_receiver_rejects_untrusted_initiator(self):
        self.right.trusted_peers.clear()
        port = await self.right.start("127.0.0.1", 0)
        peer = PeerAddress("127.0.0.1", port, self.right.fingerprint)
        with self.assertRaises(ProtocolError):
            await self.left.send(peer, "game.state", {"score": 1})


if __name__ == "__main__":
    unittest.main()
