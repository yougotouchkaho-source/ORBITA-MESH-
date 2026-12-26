import tempfile
import unittest
from pathlib import Path

from zhivaya_set import Vault, VaultError


class VaultTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.base = Path(self.temp.name)
        self.source = self.base / "source"
        self.source.mkdir()
        (self.source / "hello.txt").write_text("Первый документ", encoding="utf-8")
        (self.source / "nested").mkdir()
        (self.source / "nested" / "data.bin").write_bytes(bytes(range(256)) * 5000)
        self.vault = Vault.open(self.base / "vault", self.base / "key")

    def tearDown(self):
        self.temp.cleanup()

    def test_snapshot_verify_and_restore(self):
        snap = self.vault.create_snapshot(self.source, "initial")
        report = self.vault.verify_snapshot(snap.snapshot_id)
        self.assertTrue(report["valid"])
        target = self.base / "restored"
        self.assertEqual(self.vault.restore(snap.snapshot_id, target), 2)
        self.assertEqual((target / "hello.txt").read_text(encoding="utf-8"), "Первый документ")
        self.assertEqual((target / "nested" / "data.bin").read_bytes(),
                         (self.source / "nested" / "data.bin").read_bytes())

    def test_filename_search(self):
        snap = self.vault.create_snapshot(self.source)
        results = self.vault.search_names("hello")
        self.assertTrue(any(x["snapshot_id"] == snap.snapshot_id for x in results))

    def test_tampered_chunk_is_rejected(self):
        snap = self.vault.create_snapshot(self.source)
        manifest = self.vault._load_manifest(snap.snapshot_id)
        chunk_id = manifest["files"][0]["chunks"][0]
        chunk_path = self.vault.blobs / chunk_id[:2] / chunk_id
        chunk_path.write_bytes(b"tampered")
        with self.assertRaises(VaultError):
            self.vault.verify_snapshot(snap.snapshot_id)

    def test_retention_minimum_is_30_days(self):
        with self.assertRaises(ValueError):
            self.vault.prune(29)

    def test_missing_key_never_replaces_existing_encrypted_vault(self):
        snap = self.vault.create_snapshot(self.source, "protected")
        key_path = self.base / "key"
        key_path.unlink()
        with self.assertRaises(VaultError):
            Vault.open(self.base / "vault", key_path)
        self.assertFalse(key_path.exists())
        self.assertTrue((self.base / "vault" / "snapshots" / f"{snap.snapshot_id}.manifest").exists())

    def test_identical_plaintext_chunks_are_deduplicated(self):
        first = self.vault._store_chunk(b"same content")
        second = self.vault._store_chunk(b"same content")
        self.assertEqual(first, second)
        self.assertEqual(self.vault._read_chunk(first), b"same content")


if __name__ == "__main__":
    unittest.main()
