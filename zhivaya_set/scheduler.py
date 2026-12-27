"""Single-repository backup scheduler primitives.

Only the currently connected Kopia repository is executed. Independent target
replication is reported as pending and is never falsely marked successful.
"""
from __future__ import annotations

import fcntl
import json
import os
import stat
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .control import ControlPlaneError, append_audit, validate_config
from .storage import KopiaBackend, StorageError

class SchedulerError(RuntimeError):
    """Scheduler state or execution failure."""

def _read_state(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {"schema_version": 1, "jobs": {}}
    if path.is_symlink():
        raise SchedulerError("Scheduler state path must not be a symlink")
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SchedulerError(f"Cannot read scheduler state: {exc}") from exc
    if not isinstance(state, dict) or state.get("schema_version") != 1 or not isinstance(state.get("jobs"), dict):
        raise SchedulerError("Scheduler state has an unsupported or corrupt schema")
    return state

def _write_state(path: Path, state: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() and path.is_symlink():
        raise SchedulerError("Scheduler state path must not be a symlink")
    tmp = None
    try:
        with __import__("tempfile").NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=path.parent, prefix=".bunker-state-",
            delete=False
        ) as stream:
            tmp = Path(stream.name)
            os.chmod(tmp, stat.S_IRUSR | stat.S_IWUSR)
            json.dump(state, stream, ensure_ascii=False, sort_keys=True, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
        dir_fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    finally:
        if tmp is not None and tmp.exists():
            tmp.unlink()

def run_due_jobs(
    config: dict[str, Any],
    state_path: str | Path,
    journal_path: str | Path,
    backend: KopiaBackend | None = None,
    now: float | None = None,
    dry_run: bool = False,
    connected_target_id: str | None = None,
) -> dict[str, Any]:
    """Run due primary-repository snapshots; never claim secondary replication."""
    validate_config(config)
    backend = backend or KopiaBackend()
    current = time.time() if now is None else now
    if isinstance(current, bool) or not isinstance(current, (int, float)):
        raise SchedulerError("now must be a Unix timestamp")
    state_file = Path(state_path)
    state_file.parent.mkdir(parents=True, exist_ok=True)
    lock_path = state_file.with_name(state_file.name + ".lock")
    lock_fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, stat.S_IRUSR | stat.S_IWUSR)
    results = []
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as exc:
        os.close(lock_fd)
        raise SchedulerError("Another scheduler instance is already running") from exc
    try:
        state = _read_state(state_file)
        sources = {item["id"]: item for item in config["sources"]}
        targets = {item["id"]: item for item in config["targets"]}
        for job in config["jobs"]:
            interval = job.get("interval_seconds")
            if isinstance(interval, bool) or not isinstance(interval, int) or interval < 60:
                raise SchedulerError(f"Job {job['id']} needs interval_seconds >= 60")
            primary = [targets[t] for t in job["targets"] if targets[t]["role"] == "primary"]
            if len(primary) != 1:
                raise SchedulerError(f"Job {job['id']} must select exactly one primary target")
            if connected_target_id != primary[0]["id"]:
                raise SchedulerError(
                    f"Connected Kopia repository target is not confirmed; set BUNKER_KOPIA_TARGET_ID={primary[0]['id']} only after verifying the repository"
                )
            last = state["jobs"].get(job["id"], {}).get("last_success_epoch")
            due = last is None or current - float(last) >= interval
            result = {"job": job["id"], "due": due, "primary_target": primary[0]["id"],
                      "independent_targets_pending": [
                          targets[t]["id"] for t in job["targets"] if targets[t]["role"] == "independent"
                      ]}
            if not due:
                result["status"] = "not_due"
            elif dry_run:
                result["status"] = "would_run_primary_snapshot"
            else:
                source = sources[job["source"]]["path"]
                try:
                    output = backend.create_snapshot(source, description=f"digital-bunker:{job['id']}")
                    completed = time.time()
                    state["jobs"][job["id"]] = {
                        "last_success_epoch": completed,
                        "last_success_utc": datetime.fromtimestamp(completed, timezone.utc).isoformat(),
                        "source": job["source"], "primary_target": primary[0]["id"],
                    }
                    result.update(status="primary_snapshot_created", completed_utc=state["jobs"][job["id"]]["last_success_utc"],
                                  kopia_output=output[:1000])
                    append_audit(journal_path, "backup_primary_succeeded", {
                        "job": job["id"], "primary_target": primary[0]["id"],
                        "independent_targets_pending": result["independent_targets_pending"]
                    })
                except (StorageError, OSError, ControlPlaneError) as exc:
                    result.update(status="failed", error=str(exc)[:1000])
                    append_audit(journal_path, "backup_primary_failed", {
                        "job": job["id"], "primary_target": primary[0]["id"], "error_type": type(exc).__name__
                    })
                    results.append(result)
                    continue
            results.append(result)
        if not dry_run:
            _write_state(state_file, state)
        return {"dry_run": dry_run, "jobs": results,
                "warning": "Independent targets are not copied by this single-repository executor."}
    finally:
        fcntl.flock(lock_fd, fcntl.LOCK_UN)
        os.close(lock_fd)
