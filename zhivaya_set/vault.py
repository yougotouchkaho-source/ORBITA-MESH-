from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import tempfile
import time
import uuid
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Iterable

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

CHUNK_SIZE = 1024 * 1024
FORMAT_VERSION = 1
DEFAULT_RETENTION_DAYS = 30


class VaultError(RuntimeError):
    """Raised when a vault operation cannot be completed safely."""


@dataclass(frozen=True)
class SnapshotInfo:
    snapshot_id: str
    created_at: int
    file_count: int
    total_bytes: int
    label: str


class Vault:
    """Local encrypted vault with immutable, point-in-time file snapshots.

    Each snapshot stores a complete manifest while file content is stored as
    encrypted, content-addressed chunks. Unchanged chunks are naturally reused.
    Replication to other computers is deliberately a separate transport layer:
    this class never pretends that local storage is already three replicas.
    """

    def __init__(self, root: str | Path, key: bytes):
        self.root = Path(root).expanduser().resolve()
        if len(key) != 32:
            raise ValueError("Vault key must be exactly 32 bytes (AES-256)")
        self._cipher = AESGCM(key)
        self.blobs = self.root / "blobs"
        self.snapshots = self.root / "snapshots"
        self.db_path = self.root / "catalog.sqlite3"
        self.root.mkdir(parents=True, exist_ok=True)
        self.blobs.mkdir(exist_ok=True)
        self.snapshots.mkdir(exist_ok=True)
        self._init_db()

    @staticmethod
    def create_key() -> bytes:
        return AESGCM.generate_key(bit_length=256)

    @classmethod
    def open(cls, root: str | Path, key_path: str | Path) -> "Vault":
        key_file = Path(key_path).expanduser()
        key_file.parent.mkdir(parents=True, exist_ok=True)
        if key_file.exists():
            key = key_file.read_bytes()
            if len(key) != 32:
                raise VaultError("Key file is invalid; refusing to replace it")
        else:
            vault_root = Path(root).expanduser()
            snapshots_dir = vault_root / "snapshots"
            blobs_dir = vault_root / "blobs"
            has_encrypted_data = (
                (snapshots_dir.is_dir() and any(snapshots_dir.glob("*.manifest")))
                or (blobs_dir.is_dir() and any(p.is_file() for p in blobs_dir.rglob("*")))
            )
            if has_encrypted_data:
                raise VaultError(
                    "Vault key is missing while encrypted data exists; "
                    "restore the original key instead of generating a new one"
                )
            key = cls.create_key()
            fd = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(key)
                stream.flush()
                os.fsync(stream.fileno())
        if os.name != "nt":
            os.chmod(key_file, 0o600)
        return cls(root, key)

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.db_path, timeout=30)
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA synchronous=FULL")
        return connection

    def _init_db(self) -> None:
        with self._connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS chunks (
                    chunk_id TEXT PRIMARY KEY,
                    size INTEGER NOT NULL,
                    created_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS snapshot (
                    snapshot_id TEXT PRIMARY KEY,
                    created_at INTEGER NOT NULL,
                    label TEXT NOT NULL,
                    manifest_sha256 TEXT NOT NULL,
                    file_count INTEGER NOT NULL,
                    total_bytes INTEGER NOT NULL,
                    immutable INTEGER NOT NULL DEFAULT 1
                );
                CREATE TABLE IF NOT EXISTS snapshot_chunk (
                    snapshot_id TEXT NOT NULL REFERENCES snapshot(snapshot_id),
                    relative_path TEXT NOT NULL,
                    ordinal INTEGER NOT NULL,
                    chunk_id TEXT NOT NULL REFERENCES chunks(chunk_id),
                    plain_size INTEGER NOT NULL,
                    PRIMARY KEY(snapshot_id, relative_path, ordinal)
                );
                CREATE INDEX IF NOT EXISTS idx_snapshot_created
                    ON snapshot(created_at DESC);
            """)

    @staticmethod
    def _safe_relative(path: str) -> str:
        candidate = PurePosixPath(path.replace("\\", "/"))
        if candidate.is_absolute() or not candidate.parts:
            raise VaultError("Snapshot path must be relative")
        if any(part in ("", ".", "..") for part in candidate.parts):
            raise VaultError("Unsafe path rejected")
        return candidate.as_posix()

    def _store_chunk(self, data: bytes) -> str:
        # Stable plaintext addressing permits deduplication between snapshots.
        # The stored payload remains AES-GCM encrypted with a random nonce.
        chunk_id = hashlib.sha256(data).hexdigest()
        target = self.blobs / chunk_id[:2] / chunk_id
        if target.exists():
            if self._read_chunk(chunk_id) != data:
                raise VaultError("Content-address collision or corrupted chunk")
        else:
            nonce = os.urandom(12)
            encrypted = nonce + self._cipher.encrypt(nonce, data, b"ZHIVAYA-SET-CHUNK-v1")
            target.parent.mkdir(parents=True, exist_ok=True)
            fd, temp_name = tempfile.mkstemp(prefix=".chunk-", dir=target.parent)
            try:
                with os.fdopen(fd, "wb") as stream:
                    stream.write(encrypted)
                    stream.flush()
                    os.fsync(stream.fileno())
                try:
                    os.link(temp_name, target)
                except FileExistsError:
                    if self._read_chunk(chunk_id) != data:
                        raise VaultError("Conflicting content-addressed chunk")
            finally:
                try:
                    os.unlink(temp_name)
                except FileNotFoundError:
                    pass
        with self._connect() as db:
            db.execute("INSERT OR IGNORE INTO chunks(chunk_id,size,created_at) VALUES(?,?,?)",
                       (chunk_id, len(data), int(time.time())))
        return chunk_id

    def _read_chunk(self, chunk_id: str) -> bytes:
        if len(chunk_id) != 64 or any(c not in "0123456789abcdef" for c in chunk_id):
            raise VaultError("Invalid chunk identifier")
        source = self.blobs / chunk_id[:2] / chunk_id
        try:
            encrypted = source.read_bytes()
            plain = self._cipher.decrypt(encrypted[:12], encrypted[12:], b"ZHIVAYA-SET-CHUNK-v1")
            # Old snapshots address ciphertext; new snapshots address plaintext.
            if (hashlib.sha256(encrypted).hexdigest() != chunk_id
                    and hashlib.sha256(plain).hexdigest() != chunk_id):
                raise VaultError("Chunk integrity check failed")
            return plain
        except VaultError:
            raise
        except Exception as exc:
            raise VaultError("Chunk authentication/decryption failed") from exc

    def create_snapshot(self, source: str | Path, label: str = "") -> SnapshotInfo:
        source_root = Path(source).expanduser().resolve(strict=True)
        if not source_root.is_dir():
            raise VaultError("Source must be a directory")
        snapshot_id = uuid.uuid4().hex
        created = int(time.time())
        entries: list[dict] = []
        total = 0

        for path in sorted(source_root.rglob("*")):
            if path.is_symlink():
                continue
            if not path.is_file():
                continue
            relative = self._safe_relative(path.relative_to(source_root).as_posix())
            stat_before = path.stat()
            chunk_ids: list[str] = []
            file_size = 0
            with path.open("rb") as stream:
                while True:
                    block = stream.read(CHUNK_SIZE)
                    if not block:
                        break
                    chunk_ids.append(self._store_chunk(block))
                    file_size += len(block)
            stat_after = path.stat()
            if (stat_before.st_size, stat_before.st_mtime_ns) != (
                stat_after.st_size, stat_after.st_mtime_ns
            ) or file_size != stat_after.st_size:
                raise VaultError(f"File changed while snapshotting: {relative}")
            entries.append({
                "path": relative,
                "size": file_size,
                "mtime_ns": stat_after.st_mtime_ns,
                "chunks": chunk_ids,
            })
            total += file_size

        manifest = {
            "format": FORMAT_VERSION,
            "snapshot_id": snapshot_id,
            "created_at": created,
            "label": label[:200],
            "files": entries,
        }
        encoded = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
        digest = hashlib.sha256(encoded).hexdigest()
        nonce = os.urandom(12)
        encrypted_manifest = nonce + self._cipher.encrypt(
            nonce, encoded, b"ZHIVAYA-SET-MANIFEST-v1"
        )
        manifest_path = self.snapshots / f"{snapshot_id}.manifest"
        temp_path = manifest_path.with_suffix(".tmp")
        with temp_path.open("xb") as stream:
            stream.write(encrypted_manifest)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp_path, manifest_path)

        try:
            with self._connect() as db:
                db.execute(
                    "INSERT INTO snapshot VALUES(?,?,?,?,?,?,1)",
                    (snapshot_id, created, label[:200], digest, len(entries), total),
                )
                for item in entries:
                    for ordinal, chunk_id in enumerate(item["chunks"]):
                        db.execute(
                            "INSERT INTO snapshot_chunk VALUES(?,?,?,?,?)",
                            (snapshot_id, item["path"], ordinal, chunk_id,
                             min(CHUNK_SIZE, item["size"] - ordinal * CHUNK_SIZE)),
                        )
        except Exception:
            manifest_path.unlink(missing_ok=True)
            raise
        return SnapshotInfo(snapshot_id, created, len(entries), total, label[:200])

    def _load_manifest(self, snapshot_id: str) -> dict:
        if len(snapshot_id) != 32 or any(c not in "0123456789abcdef" for c in snapshot_id):
            raise VaultError("Invalid snapshot identifier")
        path = self.snapshots / f"{snapshot_id}.manifest"
        try:
            encrypted = path.read_bytes()
            plain = self._cipher.decrypt(
                encrypted[:12], encrypted[12:], b"ZHIVAYA-SET-MANIFEST-v1"
            )
            manifest = json.loads(plain)
        except Exception as exc:
            raise VaultError("Snapshot manifest is missing or cannot be authenticated") from exc
        with self._connect() as db:
            row = db.execute(
                "SELECT manifest_sha256,immutable FROM snapshot WHERE snapshot_id=?",
                (snapshot_id,),
            ).fetchone()
        if row is None or row[1] != 1:
            raise VaultError("Snapshot is not registered as immutable")
        if hashlib.sha256(plain).hexdigest() != row[0]:
            raise VaultError("Snapshot manifest integrity check failed")
        if manifest.get("snapshot_id") != snapshot_id or manifest.get("format") != FORMAT_VERSION:
            raise VaultError("Unsupported snapshot manifest")
        return manifest

    def list_snapshots(self, limit: int = 100) -> list[SnapshotInfo]:
        limit = max(1, min(int(limit), 1000))
        with self._connect() as db:
            rows = db.execute(
                "SELECT snapshot_id,created_at,file_count,total_bytes,label "
                "FROM snapshot ORDER BY created_at DESC, snapshot_id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [SnapshotInfo(*row) for row in rows]

    def restore(self, snapshot_id: str, destination: str | Path) -> int:
        manifest = self._load_manifest(snapshot_id)
        target_root = Path(destination).expanduser().resolve()
        target_root.mkdir(parents=True, exist_ok=True)
        restored = 0
        for item in manifest["files"]:
            relative = self._safe_relative(item["path"])
            target = (target_root / Path(*PurePosixPath(relative).parts)).resolve()
            if target != target_root and target_root not in target.parents:
                raise VaultError("Restore path escaped destination")
            target.parent.mkdir(parents=True, exist_ok=True)
            fd, temp_name = tempfile.mkstemp(prefix=".restore-", dir=target.parent)
            try:
                with os.fdopen(fd, "wb") as stream:
                    written = 0
                    for chunk_id in item["chunks"]:
                        block = self._read_chunk(chunk_id)
                        stream.write(block)
                        written += len(block)
                    stream.flush()
                    os.fsync(stream.fileno())
                if written != item["size"]:
                    raise VaultError(f"Restored size mismatch: {relative}")
                os.replace(temp_name, target)
                try:
                    os.utime(target, ns=(item["mtime_ns"], item["mtime_ns"]))
                except OSError:
                    pass
                restored += 1
            finally:
                try:
                    os.unlink(temp_name)
                except FileNotFoundError:
                    pass
        return restored

    def verify_snapshot(self, snapshot_id: str) -> dict:
        manifest = self._load_manifest(snapshot_id)
        checked = 0
        total = 0
        for item in manifest["files"]:
            size = 0
            for chunk_id in item["chunks"]:
                size += len(self._read_chunk(chunk_id))
                checked += 1
            if size != item["size"]:
                raise VaultError(f"File length mismatch: {item['path']}")
            total += size
        return {"snapshot_id": snapshot_id, "files": len(manifest["files"]),
                "chunks": checked, "bytes": total, "valid": True}

    def prune(self, retention_days: int = DEFAULT_RETENTION_DAYS,
              now: int | None = None) -> list[str]:
        """Delete expired snapshot references; shared chunks are retained safely.

        This does not claim tamper-proof WORM storage against a machine owner.
        A production immutable-retention layer must enforce deletion policy
        outside the same administrator-controlled process.
        """
        if retention_days < DEFAULT_RETENTION_DAYS:
            raise ValueError("Retention cannot be shorter than 30 days")
        cutoff = int(now if now is not None else time.time()) - retention_days * 86400
        with self._connect() as db:
            expired = [row[0] for row in db.execute(
                "SELECT snapshot_id FROM snapshot WHERE created_at < ?", (cutoff,)
            )]
            for snapshot_id in expired:
                db.execute("DELETE FROM snapshot_chunk WHERE snapshot_id=?", (snapshot_id,))
                db.execute("DELETE FROM snapshot WHERE snapshot_id=?", (snapshot_id,))
        for snapshot_id in expired:
            (self.snapshots / f"{snapshot_id}.manifest").unlink(missing_ok=True)
        # Garbage collection is intentionally separate to avoid deleting chunks
        # while another snapshot is being committed.
        return expired

    def search_names(self, query: str, limit: int = 100) -> list[dict]:
        """Search filenames in retained snapshot manifests (not document contents yet)."""
        needle = query.casefold().strip()
        if not needle:
            return []
        limit = max(1, min(int(limit), 500))
        results: list[dict] = []
        for info in self.list_snapshots(1000):
            manifest = self._load_manifest(info.snapshot_id)
            for item in manifest["files"]:
                if needle in Path(item["path"]).name.casefold() or needle in item["path"].casefold():
                    results.append({"snapshot_id": info.snapshot_id, **item})
                    if len(results) >= limit:
                        return results
        return results
