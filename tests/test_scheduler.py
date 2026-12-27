import json
from zhivaya_set.scheduler import run_due_jobs

class FakeBackend:
    def __init__(self):
        self.calls = []
    def create_snapshot(self, source, description=""):
        self.calls.append((source, description))
        return "snapshot-created"

def sample_config():
    return {
        "schema_version": 1,
        "sources": [{"id": "src", "path": "/srv/data"}],
        "targets": [
            {"id": "primary", "role": "primary", "backend": "kopia-s3", "failure_domain": "dc-a"},
            {"id": "offline", "role": "independent", "backend": "kopia-local", "failure_domain": "dc-b"},
        ],
        "jobs": [{
            "id": "nightly", "source": "src", "targets": ["primary", "offline"],
            "schedule": "daily", "interval_seconds": 86400
        }],
        "retention": {"keep_daily": 7}
    }

def test_scheduler_dry_run_does_not_call_backend_or_write_success(tmp_path):
    backend = FakeBackend()
    result = run_due_jobs(sample_config(), tmp_path/"state.json", tmp_path/"audit.jsonl",
                          backend=backend, now=100000, dry_run=True, connected_target_id="primary")
    assert result["jobs"][0]["status"] == "would_run_primary_snapshot"
    assert result["jobs"][0]["independent_targets_pending"] == ["offline"]
    assert backend.calls == []
    assert not (tmp_path/"state.json").exists()

def test_scheduler_executes_primary_and_records_pending_replica(tmp_path):
    backend = FakeBackend()
    result = run_due_jobs(sample_config(), tmp_path/"state.json", tmp_path/"audit.jsonl",
                          backend=backend, now=100000, connected_target_id="primary")
    assert result["jobs"][0]["status"] == "primary_snapshot_created"
    assert result["jobs"][0]["independent_targets_pending"] == ["offline"]
    assert backend.calls == [("/srv/data", "digital-bunker:nightly")]
    state = json.loads((tmp_path/"state.json").read_text())
    assert state["jobs"]["nightly"]["primary_target"] == "primary"
    assert "offline" not in state["jobs"]["nightly"].values()

def test_scheduler_skips_job_until_interval_elapsed(tmp_path):
    backend = FakeBackend()
    state = {"schema_version": 1, "jobs": {"nightly": {"last_success_epoch": 95000}}}
    (tmp_path/"state.json").write_text(json.dumps(state))
    result = run_due_jobs(sample_config(), tmp_path/"state.json", tmp_path/"audit.jsonl",
                          backend=backend, now=100000, connected_target_id="primary")
    assert result["jobs"][0]["status"] == "not_due"
    assert backend.calls == []
