import json
import pytest
from zhivaya_set.control import (
    ControlPlaneError, validate_config, append_audit, verify_audit
)

def config():
    return {
        "schema_version": 1,
        "sources": [{"id": "src", "path": "/srv/data"}],
        "targets": [
            {"id": "primary", "role": "primary", "backend": "kopia-s3", "failure_domain": "site-a"},
            {"id": "offline", "role": "independent", "backend": "kopia-local", "failure_domain": "site-b"},
        ],
        "jobs": [{"id": "nightly", "source": "src", "targets": ["primary", "offline"], "schedule": "daily", "interval_seconds": 86400}],
        "retention": {"keep_daily": 7, "keep_weekly": 4, "keep_monthly": 6},
    }

def test_valid_topology():
    assert validate_config(config())["valid"] is True

def test_independent_target_must_be_separate_failure_domain():
    data = config()
    data["targets"][1]["failure_domain"] = "site-a"
    with pytest.raises(ControlPlaneError, match="failure domain"):
        validate_config(data)

def test_job_must_reference_existing_source():
    data = config()
    data["jobs"][0]["source"] = "missing"
    with pytest.raises(ControlPlaneError, match="unknown source"):
        validate_config(data)

def test_secrets_are_rejected_from_config():
    data = config()
    data["targets"][0]["access_key"] = "do-not-store"
    with pytest.raises(ControlPlaneError, match="Secret-like"):
        validate_config(data)

def test_root_source_is_rejected():
    data = config()
    data["sources"][0]["path"] = "/"
    with pytest.raises(ControlPlaneError):
        validate_config(data)

def test_audit_chain_and_tamper_detection(tmp_path):
    journal = tmp_path / "audit.jsonl"
    append_audit(journal, "backup_started", {"job": "nightly"})
    append_audit(journal, "backup_finished", {"job": "nightly", "result": "ok"})
    assert verify_audit(journal)["events"] == 2
    rows = journal.read_text().splitlines()
    row = json.loads(rows[0]); row["details"]["job"] = "tampered"
    rows[0] = json.dumps(row)
    journal.write_text("\n".join(rows) + "\n")
    with pytest.raises(ControlPlaneError, match="hash mismatch"):
        verify_audit(journal)

def test_audit_rejects_secret_fields(tmp_path):
    with pytest.raises(ControlPlaneError, match="Secret-like"):
        append_audit(tmp_path / "audit.jsonl", "event", {"token": "secret"})
