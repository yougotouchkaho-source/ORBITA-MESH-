"""Declarative control plane for Digital Bunker.

This module validates backup topology and maintains a tamper-evident local
operator journal. It deliberately does not schedule, copy, prune, restore, or
mutate infrastructure.
"""
from __future__ import annotations

import hashlib
import fcntl
import json
import os
import re
import stat
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

class ControlPlaneError(RuntimeError):
    """Invalid control-plane configuration or journal state."""

_ID = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$")
_SECRET_WORDS = ("password", "secret", "token", "access_key", "private_key", "credential")

def _reject_secrets(value: Any, path: str = "$") -> None:
    if isinstance(value, dict):
        for key, child in value.items():
            lowered = str(key).lower()
            if any(word in lowered for word in _SECRET_WORDS):
                raise ControlPlaneError(f"Secret-like field is forbidden in config: {path}.{key}")
            _reject_secrets(child, f"{path}.{key}")
    elif isinstance(value, list):
        for index, child in enumerate(value):
            _reject_secrets(child, f"{path}[{index}]")

def validate_config(data: dict[str, Any]) -> dict[str, Any]:
    """Validate a versioned, secret-free backup topology document."""
    if not isinstance(data, dict) or data.get("schema_version") != 1:
        raise ControlPlaneError("schema_version must be 1")
    _reject_secrets(data)
    sources = data.get("sources")
    targets = data.get("targets")
    jobs = data.get("jobs")
    if not all(isinstance(x, list) for x in (sources, targets, jobs)):
        raise ControlPlaneError("sources, targets and jobs must be arrays")
    source_ids, target_ids = set(), set()
    for source in sources:
        if not isinstance(source, dict) or not _ID.fullmatch(str(source.get("id", ""))):
            raise ControlPlaneError("Every source needs a valid id")
        if source["id"] in source_ids:
            raise ControlPlaneError(f"Duplicate source id: {source['id']}")
        source_ids.add(source["id"])
        path = source.get("path")
        if not isinstance(path, str) or not path.startswith("/") or path == "/":
            raise ControlPlaneError(f"Source {source['id']} needs an absolute non-root path")
    for target in targets:
        if not isinstance(target, dict) or not _ID.fullmatch(str(target.get("id", ""))):
            raise ControlPlaneError("Every target needs a valid id")
        if target["id"] in target_ids:
            raise ControlPlaneError(f"Duplicate target id: {target['id']}")
        target_ids.add(target["id"])
        if not isinstance(target.get("failure_domain"), str) or not target["failure_domain"].strip():
            raise ControlPlaneError(f"Target {target['id']} needs a failure_domain")
        if target.get("role") not in ("primary", "independent"):
            raise ControlPlaneError(f"Target {target['id']} role must be primary or independent")
        if target.get("backend") not in ("kopia-local", "kopia-s3"):
            raise ControlPlaneError(f"Target {target['id']} backend must be kopia-local or kopia-s3")
    if not sources or not targets:
        raise ControlPlaneError("At least one source and one target are required")
    if not any(t["role"] == "primary" for t in targets):
        raise ControlPlaneError("At least one primary target is required")
    for job in jobs:
        if not isinstance(job, dict) or not _ID.fullmatch(str(job.get("id", ""))):
            raise ControlPlaneError("Every job needs a valid id")
        if job.get("source") not in source_ids:
            raise ControlPlaneError(f"Job {job['id']} references an unknown source")
        if not isinstance(job.get("targets"), list) or not job["targets"]:
            raise ControlPlaneError(f"Job {job['id']} needs target ids")
        if any(t not in target_ids for t in job["targets"]):
            raise ControlPlaneError(f"Job {job['id']} references an unknown target")
        if not isinstance(job.get("schedule"), str) or not job["schedule"].strip():
            raise ControlPlaneError(f"Job {job['id']} needs an explicit schedule")
        interval = job.get("interval_seconds")
        if isinstance(interval, bool) or not isinstance(interval, int) or interval < 60:
            raise ControlPlaneError(f"Job {job['id']} needs interval_seconds >= 60")
        selected = [t for t in targets if t["id"] in job["targets"]]
        primary_domains = {t["failure_domain"] for t in selected if t["role"] == "primary"}
        independent = [t for t in selected if t["role"] == "independent"]
        if len([t for t in selected if t["role"] == "primary"]) != 1:
            raise ControlPlaneError(f"Job {job['id']} must select exactly one primary target")
        if not independent:
            raise ControlPlaneError(f"Job {job['id']} has no independent target")
        if any(t["failure_domain"] in primary_domains for t in independent):
            raise ControlPlaneError(f"Job {job['id']} independent target shares a primary failure domain")
    policy = data.get("retention", {})
    if not isinstance(policy, dict):
        raise ControlPlaneError("retention must be an object")
    for key in ("keep_daily", "keep_weekly", "keep_monthly"):
        value = policy.get(key)
        if value is not None and (isinstance(value, bool) or not isinstance(value, int) or value < 0):
            raise ControlPlaneError(f"retention.{key} must be a non-negative integer")
    return {"valid": True, "sources": len(sources), "targets": len(targets),
            "jobs": len(jobs), "independent_targets_required": True,
            "retention_mode": "report-only; no deletion is performed"}

def load_config(path: str | Path) -> dict[str, Any]:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ControlPlaneError(f"Cannot read JSON config: {exc}") from exc
    return validate_config(data)

def _canonical(event: dict[str, Any]) -> bytes:
    return json.dumps(event, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":")).encode("utf-8")

def append_audit(path: str | Path, event_type: str, details: dict[str, Any] | None = None) -> dict[str, Any]:
    """Append a SHA-256 chained event; local filesystem permissions still matter."""
    if not _ID.fullmatch(event_type):
        raise ControlPlaneError("Invalid event_type")
    details = details or {}
    _reject_secrets(details, "$.details")
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists() and target.is_symlink():
        raise ControlPlaneError("Audit path must not be a symlink")
    lock_path = target.with_name(target.name + ".lock")
    lock_fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, stat.S_IRUSR | stat.S_IWUSR)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        previous = verify_audit(target)["last_hash"] if target.exists() else "0" * 64
        event = {"timestamp": datetime.now(timezone.utc).isoformat(),
                 "event_type": event_type, "details": details, "previous_hash": previous}
        event["hash"] = hashlib.sha256(_canonical(event)).hexdigest()
        line = _canonical(event) + b"\n"
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
        if hasattr(os, "O_NOFOLLOW"): flags |= os.O_NOFOLLOW
        fd = os.open(target, flags, stat.S_IRUSR | stat.S_IWUSR)
        try:
            view = memoryview(line)
            while view:
                written = os.write(fd, view)
                view = view[written:]
            os.fsync(fd)
            os.fchmod(fd, stat.S_IRUSR | stat.S_IWUSR)
        finally:
            os.close(fd)
        return event
    finally:
        fcntl.flock(lock_fd, fcntl.LOCK_UN)
        os.close(lock_fd)

def verify_audit(path: str | Path) -> dict[str, Any]:
    target = Path(path)
    if not target.exists():
        return {"valid": True, "events": 0, "last_hash": "0" * 64}
    if target.is_symlink():
        raise ControlPlaneError("Audit path must not be a symlink")
    previous, count = "0" * 64, 0
    try:
        with target.open("rb") as stream:
            for number, raw in enumerate(stream, 1):
                if not raw.endswith(b"\n"):
                    raise ControlPlaneError(f"Truncated audit record at line {number}")
                try:
                    event = json.loads(raw)
                except json.JSONDecodeError as exc:
                    raise ControlPlaneError(f"Invalid audit JSON at line {number}") from exc
                claimed = event.pop("hash", None)
                if event.get("previous_hash") != previous:
                    raise ControlPlaneError(f"Broken audit chain at line {number}")
                actual = hashlib.sha256(_canonical(event)).hexdigest()
                if claimed != actual:
                    raise ControlPlaneError(f"Audit hash mismatch at line {number}")
                previous, count = claimed, count + 1
    except OSError as exc:
        raise ControlPlaneError(f"Cannot read audit journal: {exc}") from exc
    return {"valid": True, "events": count, "last_hash": previous}
