import base64
import hashlib
import tempfile
import unittest
import uuid
from pathlib import Path
from types import SimpleNamespace

from orbita_sdk import NodeIdentity, OrbitaNode, PeerAddress
from zhivaya_set import Vault
from zhivaya_set.replication import ReplicationManager, TOPIC


class ReplicationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.base = Path(self.temp.name)
        self.key = Vault.create_key()
        self.source_vault = Vault(self.base / "source-vault", self.key)
        self.target_vault = Vault(self.base / "target-vault", self.key)
        self.source = self.base / "company"
        self.source.mkdir()
        (self.source / "report.txt").write_text("confidential report", encoding="utf-8")
        self.snapshot = self.source_vault.create_snapshot(self.source, "replica test")
        identity = NodeIdentity.load_or_create(self.base / "node.key")
        self.node = OrbitaNode(identity, app_id="com.zhivaya.set")
        self.manager = ReplicationManager(self.target_vault, self.node)

    async def asyncTearDown(self):
        await self.node.close()
        self.temp.cleanup()

    async def _message(self, transfer_id, action, **fields):
        payload = {"version": 1, "transfer_id": transfer_id, "action": action, **fields}
        message = SimpleNamespace(app_id=self.node.app_id, sender="a" * 64, payload=payload)
        await self.manager._handle_message(message)

    async def test_replica_import_is_verified_and_restorable(self):
        transfer_id = uuid.uuid4().hex
        manifest_path = self.source_vault.snapshots / f"{self.snapshot.snapshot_id}.manifest"
        encrypted_manifest = manifest_path.read_bytes()
        manifest = self.source_vault._load_manifest(self.snapshot.snapshot_id)
        chunk_ids = sorted({chunk for item in manifest["files"] for chunk in item["chunks"]})
        parts = [encrypted_manifest[i:i + 512 * 1024]
                 for i in range(0, len(encrypted_manifest), 512 * 1024)] or [b""]
        await self._message(
            transfer_id, "begin", snapshot_id=self.snapshot.snapshot_id,
            manifest_sha256=hashlib.sha256(encrypted_manifest).hexdigest(),
            manifest_parts=len(parts), manifest_bytes=len(encrypted_manifest),
            chunk_count=len(chunk_ids)
        )
        for index, part in enumerate(parts):
            await self._message(transfer_id, "manifest_part", index=index,
                                data=base64.b64encode(part).decode("ascii"))
        for chunk_id in chunk_ids:
            raw = (self.source_vault.blobs / chunk_id[:2] / chunk_id).read_bytes()
            await self._message(transfer_id, "chunk", chunk_id=chunk_id,
                                data=base64.b64encode(raw).decode("ascii"))
        await self._message(transfer_id, "commit")
        self.assertTrue(self.target_vault.verify_snapshot(self.snapshot.snapshot_id)["valid"])
        restored = self.base / "restored"
        self.target_vault.restore(self.snapshot.snapshot_id, restored)
        self.assertEqual((restored / "report.txt").read_text(encoding="utf-8"),
                         "confidential report")

    async def test_durable_queue_records_offline_peer_and_retry(self):
        fingerprint = "b" * 64
        self.node.trust(fingerprint)
        peer = PeerAddress("127.0.0.1", 1, fingerprint)
        self.manager.register_peer(peer)
        initial = self.manager.enqueue_snapshot(self.snapshot.snapshot_id)
        self.assertFalse(initial["protected"])
        self.assertEqual(initial["confirmed_total_copies"], 1)
        results = await self.manager.run_pending(limit=1)
        self.assertEqual(len(results), 1)
        self.assertFalse(results[0]["accepted"])
        status = self.manager.replication_status(self.snapshot.snapshot_id)
        self.assertEqual(status["peers"][0]["job_status"], "failed")
        self.assertGreater(status["peers"][0]["next_attempt"], 0)

    async def test_transfer_identifier_path_traversal_is_rejected(self):
        with self.assertRaises(Exception):
            await self._message("../" * 10 + "..", "begin",
                                snapshot_id="1" * 32, manifest_sha256="2" * 64,
                                manifest_parts=1, manifest_bytes=1, chunk_count=0)

    async def test_corrupted_chunk_is_rejected(self):
        transfer_id = uuid.uuid4().hex
        raw = bytes(28)
        chunk_id = hashlib.sha256(raw).hexdigest()
        await self._message(transfer_id, "begin", snapshot_id="1" * 32,
                            manifest_sha256="2" * 64, manifest_parts=1,
                            manifest_bytes=1, chunk_count=1)
        with self.assertRaises(Exception):
            await self._message(transfer_id, "chunk", chunk_id=chunk_id,
                                data=base64.b64encode(raw).decode("ascii"))


if __name__ == "__main__":
    unittest.main()
