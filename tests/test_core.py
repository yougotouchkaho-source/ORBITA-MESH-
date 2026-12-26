import os
import tempfile
import unittest
import socket
import threading
from argparse import Namespace
from pathlib import Path

import orbita


class CoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.old_home = os.environ.get("ORBITA_HOME")
        os.environ["ORBITA_HOME"] = self.tmp.name
        orbita.APP_DIR = Path(self.tmp.name)
        orbita.IDENTITY_FILE = orbita.APP_DIR / "identity.ed25519"
        orbita.DB_FILE = orbita.APP_DIR / "mesh.sqlite3"
        orbita.TRUST_FILE = orbita.APP_DIR / "trusted_peers.json"

    def tearDown(self):
        if self.old_home is None:
            os.environ.pop("ORBITA_HOME", None)
        else:
            os.environ["ORBITA_HOME"] = self.old_home
        self.tmp.cleanup()

    def test_identity_is_persistent_and_private_file(self):
        first = orbita.ensure_identity()
        fp1 = orbita.fingerprint(orbita.raw_public(first.public_key()))
        second = orbita.ensure_identity()
        fp2 = orbita.fingerprint(orbita.raw_public(second.public_key()))
        self.assertEqual(fp1, fp2)
        self.assertEqual(orbita.IDENTITY_FILE.stat().st_mode & 0o777, 0o600)

    def test_trust_store_round_trip(self):
        fp = "a" * 64
        orbita.save_trusted({fp})
        self.assertIn(fp, orbita.load_trusted())

    def test_message_storage_is_idempotent(self):
        orbita.store_message("b" * 64, "in", "hello", "msg-1")
        orbita.store_message("b" * 64, "in", "hello", "msg-1")
        import sqlite3
        with sqlite3.connect(orbita.DB_FILE) as db:
            count = db.execute("SELECT COUNT(*) FROM messages").fetchone()[0]
        self.assertEqual(count, 1)

    def test_fingerprint_is_sha256_hex(self):
        self.assertEqual(len(orbita.fingerprint(b"public key")), 64)

    def test_discovery_beacon_signature_round_trip(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        key = Ed25519PrivateKey.generate()
        packet = orbita.make_discovery_beacon(key, 47831, node_name="test-node", now=1000)
        peer = orbita.parse_discovery_beacon(packet, now=1000)
        self.assertEqual(peer["fingerprint"], orbita.fingerprint(orbita.raw_public(key.public_key())))
        self.assertEqual(peer["tcp_port"], 47831)
        self.assertEqual(peer["node_name"], "test-node")

    def test_discovery_rejects_tampering_and_stale_beacons(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        key = Ed25519PrivateKey.generate()
        packet = orbita.make_discovery_beacon(key, 47831, now=1000)
        import json
        envelope = json.loads(packet)
        envelope["payload"]["tcp_port"] = 9999
        with self.assertRaises(Exception):
            orbita.parse_discovery_beacon(json.dumps(envelope).encode(), now=1000)
        with self.assertRaisesRegex(ValueError, "Stale"):
            orbita.parse_discovery_beacon(packet, now=1100)

    def test_message_idempotency_and_collision_protection(self):
        peer = "c" * 64
        self.assertTrue(orbita.store_message(peer, "in", "hello", "stable-id"))
        self.assertFalse(orbita.store_message(peer, "in", "hello", "stable-id"))
        with self.assertRaisesRegex(ValueError, "collision"):
            orbita.store_message(peer, "in", "tampered", "stable-id")

    def test_history_limit_validation(self):
        with self.assertRaises(ValueError):
            orbita.list_messages(0)
        with self.assertRaises(ValueError):
            orbita.list_messages(501)

    def test_history_returns_newest_and_peer_filter(self):
        peer_a, peer_b = "d" * 64, "e" * 64
        orbita.store_message(peer_a, "in", "first", "history-1")
        orbita.store_message(peer_b, "out", "second", "history-2")
        rows = orbita.list_messages(10, peer_b)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0][3], "second")

    def test_discovered_peer_persistence_and_update(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        key = Ed25519PrivateKey.generate()
        public_key = orbita.raw_public(key.public_key())
        peer = {
            "fingerprint": orbita.fingerprint(public_key),
            "public_key": public_key,
            "address": "192.0.2.10",
            "tcp_port": 47831,
            "node_name": "peer-one",
            "timestamp": 1000.0,
        }
        orbita.save_discovered_peer(peer)
        saved = orbita.get_peer(peer["fingerprint"])
        self.assertIsNotNone(saved)
        self.assertEqual(saved[1:4], ("192.0.2.10", 47831, "peer-one"))
        peer["address"] = "192.0.2.11"
        peer["timestamp"] = 1001.0
        orbita.save_discovered_peer(peer)
        self.assertEqual(orbita.get_peer(peer["fingerprint"])[1], "192.0.2.11")

    def test_discovered_peer_rejects_fingerprint_mismatch(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        key = Ed25519PrivateKey.generate()
        peer = {
            "fingerprint": "0" * 64,
            "public_key": orbita.raw_public(key.public_key()),
            "address": "192.0.2.10",
            "tcp_port": 47831,
            "node_name": "peer-one",
            "timestamp": 1000.0,
        }
        with self.assertRaisesRegex(ValueError, "does not match"):
            orbita.save_discovered_peer(peer)

    def test_direct_encrypted_peer_message_round_trip(self):
        server_key = orbita.ensure_identity()
        server_fp = orbita.fingerprint(orbita.raw_public(server_key.public_key()))
        server_dir = Path(self.tmp.name) / "server"
        client_dir = Path(self.tmp.name) / "client"
        server_dir.mkdir()
        client_dir.mkdir()

        def configure(path):
            orbita.APP_DIR = path
            orbita.IDENTITY_FILE = path / "identity.ed25519"
            orbita.DB_FILE = path / "mesh.sqlite3"
            orbita.TRUST_FILE = path / "trusted_peers.json"

        configure(server_dir)
        server_key = orbita.ensure_identity()
        server_fp = orbita.fingerprint(orbita.raw_public(server_key.public_key()))
        configure(client_dir)
        client_key = orbita.ensure_identity()
        client_fp = orbita.fingerprint(orbita.raw_public(client_key.public_key()))
        orbita.save_trusted({server_fp})
        configure(server_dir)
        orbita.save_trusted({client_fp})

        import json
        import sqlite3
        node_context = threading.local()
        original_store_message = orbita.store_message
        original_load_trusted = orbita.load_trusted

        def isolated_load_trusted():
            path = server_dir if getattr(node_context, "role", "client") == "server" else client_dir
            trust_file = path / "trusted_peers.json"
            return set(json.loads(trust_file.read_text("utf-8"))) if trust_file.exists() else set()

        def isolated_store_message(peer_fp, direction, body, message_id):
            path = server_dir if direction == "in" else client_dir
            db_path = path / "mesh.sqlite3"
            with sqlite3.connect(db_path) as db:
                db.execute("""
                    CREATE TABLE IF NOT EXISTS messages (
                        id TEXT PRIMARY KEY,
                        peer_fingerprint TEXT NOT NULL,
                        direction TEXT NOT NULL CHECK(direction IN ('in','out')),
                        body TEXT NOT NULL,
                        created_at REAL NOT NULL
                    )
                """)
                existing = db.execute(
                    "SELECT peer_fingerprint, body FROM messages WHERE id=?", (message_id,)
                ).fetchone()
                if existing:
                    if existing != (peer_fp, body):
                        raise ValueError("Message ID collision")
                    return False
                db.execute(
                    "INSERT INTO messages VALUES(?,?,?,?,?)",
                    (message_id, peer_fp, direction, body, __import__("time").time())
                )
                return True

        orbita.load_trusted = isolated_load_trusted
        orbita.store_message = isolated_store_message

        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        errors = []

        def accept_one():
            try:
                conn, _ = listener.accept()
                node_context.role = "server"
                orbita.handle_connection(conn, server_key)
            except Exception as exc:
                errors.append(exc)
            finally:
                listener.close()

        thread = threading.Thread(target=accept_one, daemon=True)
        thread.start()
        try:
            orbita.APP_DIR = client_dir
            orbita.IDENTITY_FILE = client_dir / "identity.ed25519"
            orbita.DB_FILE = client_dir / "mesh.sqlite3"
            orbita.TRUST_FILE = client_dir / "trusted_peers.json"
            orbita.cmd_send(Namespace(host="127.0.0.1", port=port, text="integration hello"))
            thread.join(timeout=5)
            self.assertFalse(thread.is_alive(), "server did not finish")
            self.assertEqual(errors, [])
            with sqlite3.connect(server_dir / "mesh.sqlite3") as db:
                row = db.execute("SELECT body, direction FROM messages").fetchone()
            self.assertEqual(row, ("integration hello", "in"))
        finally:
            orbita.store_message = original_store_message
            orbita.load_trusted = original_load_trusted


if __name__ == "__main__":
    unittest.main()
