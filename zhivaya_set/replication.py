from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any

from orbita_sdk import OrbitaNode, PeerAddress, OrbitaMessage
from .vault import Vault, VaultError

TOPIC = "zhivaya.replica.v1"
MANIFEST_PART_BYTES = 512 * 1024
MAX_MANIFEST_BYTES = 64 * 1024 * 1024
MAX_CHUNKS_PER_SNAPSHOT = 200_000
MAX_FILES_PER_SNAPSHOT = 100_000
MAX_SNAPSHOT_BYTES = 8 * 1024 * 1024 * 1024
MAX_TRANSFER_STAGED_BYTES = MAX_SNAPSHOT_BYTES + MAX_MANIFEST_BYTES


class ReplicationError(RuntimeError):
    pass


class ReplicationManager:
    """Encrypted snapshot replication over authenticated ORBITA direct sessions.

    Replication copies already-encrypted vault objects. The receiver verifies
    ciphertext hashes, AES-GCM tags, manifest structure and every referenced
    chunk before publishing a snapshot in its local catalog.
    """

    def __init__(self, vault: Vault, node: OrbitaNode, staging_root: str | Path | None = None):
        self.vault = vault
        self.node = node
        self.staging_root = Path(staging_root or (vault.root / "replication-staging")).resolve()
        self.staging_root.mkdir(parents=True, exist_ok=True)
        self.node.subscribe(TOPIC, self._handle_message)
        self._init_tables()

    def _init_tables(self) -> None:
        with self.vault._connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS replica_peer (
                    fingerprint TEXT PRIMARY KEY,
                    host TEXT NOT NULL,
                    port INTEGER NOT NULL,
                    desired_copies INTEGER NOT NULL DEFAULT 3,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    last_success INTEGER,
                    last_error TEXT
                );
                CREATE TABLE IF NOT EXISTS replica_receipt (
                    snapshot_id TEXT NOT NULL,
                    peer_fingerprint TEXT NOT NULL,
                    received_at INTEGER NOT NULL,
                    chunk_count INTEGER NOT NULL,
                    bytes_sent INTEGER NOT NULL,
                    PRIMARY KEY(snapshot_id, peer_fingerprint)
                );
                CREATE TABLE IF NOT EXISTS replica_job (
                    snapshot_id TEXT NOT NULL,
                    peer_fingerprint TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pending',
                    attempts INTEGER NOT NULL DEFAULT 0,
                    next_attempt INTEGER NOT NULL DEFAULT 0,
                    updated_at INTEGER NOT NULL,
                    last_error TEXT,
                    PRIMARY KEY(snapshot_id, peer_fingerprint)
                );
            """)

    def register_peer(self, peer: PeerAddress, desired_copies: int = 3) -> None:
        if peer.fingerprint not in self.node.trusted_peers:
            raise PermissionError("Replica peer must be explicitly trusted in ORBITA")
        if not (1 <= peer.port <= 65535) or not peer.host or len(peer.host) > 255:
            raise ValueError("Invalid peer endpoint")
        if not (2 <= desired_copies <= 10):
            raise ValueError("desired_copies must be between 2 and 10")
        with self.vault._connect() as db:
            db.execute("""
                INSERT INTO replica_peer(fingerprint,host,port,desired_copies,enabled)
                VALUES(?,?,?,?,1)
                ON CONFLICT(fingerprint) DO UPDATE SET
                    host=excluded.host, port=excluded.port,
                    desired_copies=excluded.desired_copies, enabled=1
            """, (peer.fingerprint, peer.host, peer.port, desired_copies))

    def peers(self) -> list[dict[str, Any]]:
        with self.vault._connect() as db:
            rows = db.execute("""
                SELECT p.fingerprint,p.host,p.port,p.desired_copies,p.enabled,
                       p.last_success,p.last_error,
                       (SELECT COUNT(*) FROM replica_receipt r
                        WHERE r.peer_fingerprint=p.fingerprint) AS snapshots_received
                FROM replica_peer p ORDER BY p.fingerprint
            """).fetchall()
        return [dict(zip(("fingerprint","host","port","desired_copies","enabled",
                          "last_success","last_error","snapshots_received"), row))
                for row in rows]

    async def replicate(self, snapshot_id: str, peer: PeerAddress) -> dict[str, Any]:
        if peer.fingerprint not in self.node.trusted_peers:
            raise PermissionError("Peer is not trusted")
        manifest_path = self.vault.snapshots / f"{snapshot_id}.manifest"
        manifest = self.vault._load_manifest(snapshot_id)
        encrypted_manifest = manifest_path.read_bytes()
        if len(encrypted_manifest) > MAX_MANIFEST_BYTES:
            raise ReplicationError("Manifest exceeds replication limit")
        chunk_ids = sorted({chunk for item in manifest["files"] for chunk in item["chunks"]})
        if len(chunk_ids) > MAX_CHUNKS_PER_SNAPSHOT:
            raise ReplicationError("Snapshot has too many chunks")
        transfer_id = uuid.uuid4().hex
        manifest_parts = [
            encrypted_manifest[i:i + MANIFEST_PART_BYTES]
            for i in range(0, len(encrypted_manifest), MANIFEST_PART_BYTES)
        ] or [b""]
        bytes_sent = 0

        async def send(action: str, **fields: Any) -> None:
            payload = {"version": 1, "transfer_id": transfer_id, "action": action, **fields}
            await self.node.send(peer, TOPIC, payload)
        try:
            await send("begin", snapshot_id=snapshot_id,
                       manifest_sha256=hashlib.sha256(encrypted_manifest).hexdigest(),
                       manifest_parts=len(manifest_parts), manifest_bytes=len(encrypted_manifest),
                       chunk_count=len(chunk_ids))
            for index, part in enumerate(manifest_parts):
                encoded = base64.b64encode(part).decode("ascii")
                await send("manifest_part", index=index, data=encoded)
                bytes_sent += len(part)
            for chunk_id in chunk_ids:
                raw = (self.vault.blobs / chunk_id[:2] / chunk_id).read_bytes()
                self.vault._read_chunk(chunk_id)
                await send("chunk", chunk_id=chunk_id,
                           data=base64.b64encode(raw).decode("ascii"))
                bytes_sent += len(raw)
            await send("commit")
            with self.vault._connect() as db:
                db.execute("""
                    INSERT OR REPLACE INTO replica_receipt
                    VALUES(?,?,?, ?,?)
                """, (snapshot_id, peer.fingerprint, int(time.time()),
                      len(chunk_ids), bytes_sent))
                db.execute("""
                    UPDATE replica_peer SET last_success=?,last_error=NULL
                    WHERE fingerprint=?
                """, (int(time.time()), peer.fingerprint))
            return {"snapshot_id": snapshot_id, "peer": peer.fingerprint,
                    "chunks": len(chunk_ids), "bytes_sent": bytes_sent, "accepted": True}
        except Exception as exc:
            with self.vault._connect() as db:
                db.execute("UPDATE replica_peer SET last_error=? WHERE fingerprint=?",
                           (str(exc)[:500], peer.fingerprint))
            raise

    def enqueue_snapshot(self, snapshot_id: str) -> dict[str, Any]:
        """Persist jobs for all enabled peers; one local copy is counted separately."""
        self.vault._load_manifest(snapshot_id)
        now = int(time.time())
        with self.vault._connect() as db:
            peers = db.execute(
                "SELECT fingerprint FROM replica_peer WHERE enabled=1"
            ).fetchall()
            for (fingerprint,) in peers:
                db.execute("""
                    INSERT INTO replica_job(snapshot_id,peer_fingerprint,status,attempts,
                                            next_attempt,updated_at,last_error)
                    VALUES(?,?,'pending',0,?,?,NULL)
                    ON CONFLICT(snapshot_id,peer_fingerprint) DO UPDATE SET
                        status=CASE WHEN replica_job.status='complete'
                                    THEN replica_job.status ELSE 'pending' END,
                        next_attempt=MIN(replica_job.next_attempt,excluded.next_attempt),
                        updated_at=excluded.updated_at
                """, (snapshot_id, fingerprint, now, now))
        return self.replication_status(snapshot_id)

    def replication_status(self, snapshot_id: str) -> dict[str, Any]:
        self.vault._load_manifest(snapshot_id)
        with self.vault._connect() as db:
            peer_rows = db.execute("""
                SELECT p.fingerprint,p.enabled,r.received_at,j.status,j.attempts,
                       j.next_attempt,j.last_error
                FROM replica_peer p
                LEFT JOIN replica_receipt r
                  ON r.peer_fingerprint=p.fingerprint AND r.snapshot_id=?
                LEFT JOIN replica_job j
                  ON j.peer_fingerprint=p.fingerprint AND j.snapshot_id=?
                ORDER BY p.fingerprint
            """, (snapshot_id, snapshot_id)).fetchall()
        remote = sum(1 for row in peer_rows if row[2] is not None)
        target = 3
        return {
            "snapshot_id": snapshot_id,
            "local_copy": True,
            "confirmed_remote_copies": remote,
            "confirmed_total_copies": 1 + remote,
            "target_copies": target,
            "protected": 1 + remote >= target,
            "peers": [
                {"fingerprint": row[0], "enabled": bool(row[1]),
                 "received_at": row[2], "job_status": row[3],
                 "attempts": row[4], "next_attempt": row[5], "last_error": row[6]}
                for row in peer_rows
            ],
        }

    def recover_stale_jobs(self, stale_after_seconds: int = 300) -> int:
        cutoff = int(time.time()) - max(60, stale_after_seconds)
        with self.vault._connect() as db:
            cursor = db.execute("""
                UPDATE replica_job SET status='pending',next_attempt=0,updated_at=?,
                    last_error='Recovered stale in-progress job'
                WHERE status='running' AND updated_at < ?
            """, (int(time.time()), cutoff))
            return cursor.rowcount

    async def run_pending(self, limit: int = 10) -> list[dict[str, Any]]:
        """Run due durable jobs; failed jobs receive bounded exponential backoff."""
        limit = max(1, min(int(limit), 100))
        self.recover_stale_jobs()
        now = int(time.time())
        with self.vault._connect() as db:
            jobs = db.execute("""
                SELECT j.snapshot_id,j.peer_fingerprint,j.attempts,p.host,p.port
                FROM replica_job j
                JOIN replica_peer p ON p.fingerprint=j.peer_fingerprint
                WHERE p.enabled=1 AND j.status IN ('pending','failed')
                  AND j.next_attempt <= ?
                ORDER BY j.next_attempt,j.updated_at
                LIMIT ?
            """, (now, limit)).fetchall()
        results: list[dict[str, Any]] = []
        for snapshot_id, fingerprint, attempts, host, port in jobs:
            with self.vault._connect() as db:
                db.execute("""
                    UPDATE replica_job SET status='running',attempts=attempts+1,
                        updated_at=?,last_error=NULL
                    WHERE snapshot_id=? AND peer_fingerprint=?
                """, (int(time.time()), snapshot_id, fingerprint))
            peer = PeerAddress(host, port, fingerprint)
            try:
                result = await self.replicate(snapshot_id, peer)
                with self.vault._connect() as db:
                    db.execute("""
                        UPDATE replica_job SET status='complete',updated_at=?,
                            next_attempt=0,last_error=NULL
                        WHERE snapshot_id=? AND peer_fingerprint=?
                    """, (int(time.time()), snapshot_id, fingerprint))
                results.append(result)
            except Exception as exc:
                next_attempt = int(time.time()) + min(3600, 30 * (2 ** min(attempts, 7)))
                with self.vault._connect() as db:
                    db.execute("""
                        UPDATE replica_job SET status='failed',updated_at=?,
                            next_attempt=?,last_error=?
                        WHERE snapshot_id=? AND peer_fingerprint=?
                    """, (int(time.time()), next_attempt, str(exc)[:500],
                          snapshot_id, fingerprint))
                results.append({"snapshot_id": snapshot_id, "peer": fingerprint,
                                "accepted": False, "retry_at": next_attempt,
                                "error": str(exc)[:300]})
        return results

    async def replicate_to_registered(self, snapshot_id: str) -> list[dict[str, Any]]:
        results = []
        for item in self.peers():
            if not item["enabled"]:
                continue
            peer = PeerAddress(item["host"], item["port"], item["fingerprint"])
            try:
                results.append(await self.replicate(snapshot_id, peer))
            except Exception as exc:
                results.append({"peer": peer.fingerprint, "accepted": False,
                                "error": str(exc)[:300]})
        return results

    async def _handle_message(self, message: OrbitaMessage) -> None:
        if message.app_id != self.node.app_id:
            raise ReplicationError("Application ID mismatch")
        payload = message.payload
        if not isinstance(payload, dict) or payload.get("version") != 1:
            raise ReplicationError("Unsupported replication message")
        transfer_id = payload.get("transfer_id")
        if (not isinstance(transfer_id, str) or len(transfer_id) != 32
                or any(ch not in "0123456789abcdef" for ch in transfer_id)):
            raise ReplicationError("Invalid transfer identifier")
        action = payload.get("action")
        transfer = self.staging_root / transfer_id

        if action == "begin":
            snapshot_id = payload.get("snapshot_id")
            digest = payload.get("manifest_sha256")
            parts = payload.get("manifest_parts")
            manifest_bytes = payload.get("manifest_bytes")
            chunks = payload.get("chunk_count")
            if (not isinstance(snapshot_id, str) or len(snapshot_id) != 32
                    or any(ch not in "0123456789abcdef" for ch in snapshot_id)
                    or not isinstance(digest, str) or len(digest) != 64
                    or any(ch not in "0123456789abcdef" for ch in digest)
                    or not isinstance(parts, int) or not 1 <= parts <= 128
                    or not isinstance(manifest_bytes, int)
                    or not 1 <= manifest_bytes <= MAX_MANIFEST_BYTES
                    or not isinstance(chunks, int) or not 0 <= chunks <= MAX_CHUNKS_PER_SNAPSHOT):
                raise ReplicationError("Invalid transfer declaration")
            now = int(time.time())
            for stale in self.staging_root.iterdir():
                if stale.is_dir() and now - int(stale.stat().st_mtime) > 86400:
                    shutil.rmtree(stale, ignore_errors=True)
            active = [item for item in self.staging_root.iterdir() if item.is_dir()]
            if len(active) >= 16:
                raise ReplicationError("Too many concurrent replica transfers")
            if transfer.exists():
                raise ReplicationError("Transfer identifier already exists")
            transfer.mkdir(mode=0o700)
            metadata = {"snapshot_id": snapshot_id, "manifest_sha256": digest,
                        "manifest_parts": parts, "manifest_bytes": manifest_bytes,
                        "chunk_count": chunks, "sender": message.sender}
            (transfer / "metadata.json").write_text(json.dumps(metadata), encoding="utf-8")
            (transfer / "manifest-parts").mkdir()
            (transfer / "chunks").mkdir()
            return

        if not transfer.is_dir():
            raise ReplicationError("Unknown or expired transfer")
        metadata_path = transfer / "metadata.json"
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
        if metadata["sender"] != message.sender:
            raise ReplicationError("Transfer sender changed")

        if action == "manifest_part":
            index = payload.get("index")
            data = payload.get("data")
            if not isinstance(index, int) or not 0 <= index < metadata["manifest_parts"]:
                raise ReplicationError("Invalid manifest part index")
            if not isinstance(data, str) or len(data) > MANIFEST_PART_BYTES * 2:
                raise ReplicationError("Invalid manifest part")
            try:
                raw = base64.b64decode(data, validate=True)
            except Exception as exc:
                raise ReplicationError("Invalid manifest part encoding") from exc
            if len(raw) > MANIFEST_PART_BYTES:
                raise ReplicationError("Manifest part too large")
            target = transfer / "manifest-parts" / f"{index:04d}.part"
            if target.exists():
                raise ReplicationError("Duplicate manifest part")
            target.write_bytes(raw)
            return

        if action == "chunk":
            chunk_id = payload.get("chunk_id")
            data = payload.get("data")
            if (not isinstance(chunk_id, str) or len(chunk_id) != 64
                    or any(c not in "0123456789abcdef" for c in chunk_id)
                    or not isinstance(data, str) or len(data) > 1_500_000):
                raise ReplicationError("Invalid chunk payload")
            try:
                raw = base64.b64decode(data, validate=True)
            except Exception as exc:
                raise ReplicationError("Invalid chunk encoding") from exc
            if len(raw) < 28 or len(raw) > 1024 * 1024 + 28:
                raise ReplicationError("Invalid encrypted chunk size")
            try:
                plain_chunk = self.vault._cipher.decrypt(raw[:12], raw[12:], b"ZHIVAYA-SET-CHUNK-v1")
            except Exception as exc:
                raise ReplicationError("Chunk authentication failed") from exc
            if (hashlib.sha256(raw).hexdigest() != chunk_id
                    and hashlib.sha256(plain_chunk).hexdigest() != chunk_id):
                raise ReplicationError("Chunk hash mismatch")
            staged_bytes = sum(p.stat().st_size for p in transfer.rglob("*") if p.is_file())
            if staged_bytes + len(raw) > MAX_TRANSFER_STAGED_BYTES:
                raise ReplicationError("Transfer exceeds aggregate staging limit")
            target = transfer / "chunks" / chunk_id
            if target.exists():
                raise ReplicationError("Duplicate chunk")
            target.write_bytes(raw)
            return

        if action == "commit":
            parts_dir = transfer / "manifest-parts"
            part_paths = sorted(parts_dir.glob("*.part"))
            if len(part_paths) != metadata["manifest_parts"]:
                raise ReplicationError("Manifest parts are incomplete")
            encrypted_manifest = b"".join(path.read_bytes() for path in part_paths)
            if (len(encrypted_manifest) != metadata["manifest_bytes"]
                    or hashlib.sha256(encrypted_manifest).hexdigest() != metadata["manifest_sha256"]):
                raise ReplicationError("Manifest transfer integrity failed")
            try:
                plain = self.vault._cipher.decrypt(
                    encrypted_manifest[:12], encrypted_manifest[12:],
                    b"ZHIVAYA-SET-MANIFEST-v1"
                )
                manifest = json.loads(plain)
            except Exception as exc:
                raise ReplicationError("Manifest authentication failed") from exc
            snapshot_id = metadata["snapshot_id"]
            if manifest.get("snapshot_id") != snapshot_id or manifest.get("format") != 1:
                raise ReplicationError("Manifest identity/version mismatch")
            files = manifest.get("files")
            if not isinstance(files, list) or len(files) > MAX_FILES_PER_SNAPSHOT:
                raise ReplicationError("Invalid manifest file list")
            references: dict[str, int] = {}
            chunk_plain_sizes: dict[str, int] = {}
            total_bytes = 0
            seen_paths: set[str] = set()
            for item in files:
                if not isinstance(item, dict):
                    raise ReplicationError("Invalid manifest entry")
                relative = self.vault._safe_relative(item.get("path", ""))
                if relative in seen_paths:
                    raise ReplicationError("Duplicate path in manifest")
                seen_paths.add(relative)
                size = item.get("size")
                chunks = item.get("chunks")
                if (not isinstance(size, int) or size < 0 or not isinstance(chunks, list)
                        or not isinstance(item.get("mtime_ns"), int)):
                    raise ReplicationError("Invalid file metadata")
                if len(chunks) > (size // (1024 * 1024) + 1) or (size > 0 and not chunks):
                    raise ReplicationError("File has an impossible chunk count")
                total_bytes += size
                if total_bytes > MAX_SNAPSHOT_BYTES:
                    raise ReplicationError("Snapshot exceeds aggregate size limit")
                for chunk_id in chunks:
                    if (not isinstance(chunk_id, str) or len(chunk_id) != 64
                            or any(ch not in "0123456789abcdef" for ch in chunk_id)):
                        raise ReplicationError("Invalid chunk reference")
                    references[chunk_id] = 1
            if not isinstance(manifest.get("created_at"), int) or not isinstance(manifest.get("label", ""), str):
                raise ReplicationError("Invalid snapshot metadata")
            if len(references) != metadata["chunk_count"]:
                raise ReplicationError("Declared chunk count mismatch")
            for chunk_id in references:
                staged = transfer / "chunks" / chunk_id
                if not staged.is_file():
                    existing = self.vault.blobs / chunk_id[:2] / chunk_id
                    if not existing.is_file():
                        raise ReplicationError(f"Missing chunk: {chunk_id}")
                    raw = existing.read_bytes()
                else:
                    raw = staged.read_bytes()
                try:
                    plain_chunk = self.vault._cipher.decrypt(raw[:12], raw[12:], b"ZHIVAYA-SET-CHUNK-v1")
                except Exception as exc:
                    raise ReplicationError("Stored chunk authentication failed") from exc
                if (hashlib.sha256(raw).hexdigest() != chunk_id
                        and hashlib.sha256(plain_chunk).hexdigest() != chunk_id):
                    raise ReplicationError("Stored chunk hash mismatch")
                chunk_plain_sizes[chunk_id] = len(plain_chunk)
            for item in files:
                if sum(chunk_plain_sizes[chunk_id] for chunk_id in item["chunks"]) != item["size"]:
                    raise ReplicationError("Manifest file size does not match its chunks")

            snapshot_path = self.vault.snapshots / f"{snapshot_id}.manifest"
            if snapshot_path.exists():
                existing = self.vault._load_manifest(snapshot_id)
                if existing != manifest:
                    raise ReplicationError("Snapshot ID collision")
                shutil.rmtree(transfer)
                return
            for chunk_id in references:
                staged = transfer / "chunks" / chunk_id
                if staged.exists():
                    destination = self.vault.blobs / chunk_id[:2] / chunk_id
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    if not destination.exists():
                        os.replace(staged, destination)
            nonce = encrypted_manifest[:12]
            plain_hash = hashlib.sha256(plain).hexdigest()
            temp_manifest = snapshot_path.with_suffix(".tmp")
            temp_manifest.write_bytes(encrypted_manifest)
            os.replace(temp_manifest, snapshot_path)
            created_at = manifest.get("created_at")
            label = str(manifest.get("label", ""))[:200]
            if not isinstance(created_at, int):
                snapshot_path.unlink(missing_ok=True)
                raise ReplicationError("Invalid snapshot timestamp")
            try:
                with self.vault._connect() as db:
                    db.execute("INSERT INTO snapshot VALUES(?,?,?,?,?,?,1)",
                               (snapshot_id, created_at, label, plain_hash, len(files), total_bytes))
                    for item in files:
                        for ordinal, chunk_id in enumerate(item["chunks"]):
                            plain_chunk = self.vault._read_chunk(chunk_id)
                            db.execute("INSERT OR IGNORE INTO chunks VALUES(?,?,?)",
                                       (chunk_id, len(plain_chunk), int(time.time())))
                            db.execute("INSERT INTO snapshot_chunk VALUES(?,?,?,?,?)",
                                       (snapshot_id, item["path"], ordinal, chunk_id,
                                        len(plain_chunk)))
            except Exception:
                snapshot_path.unlink(missing_ok=True)
                raise
            shutil.rmtree(transfer)
            return

        raise ReplicationError("Unknown replication action")
