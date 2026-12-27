# Digital Bunker control plane

The control plane validates a secret-free JSON topology, checks independent
failure-domain declarations, and maintains a SHA-256 chained local JSONL journal.

## Validate topology

```sh
bunker-storage control validate config/bunker.example.json
```

Failure-domain labels are operator claims; software cannot prove physical
independence. Do not put credentials in configuration or journal details.

## Scheduler

Every job declares `interval_seconds` (minimum 60). Preview:

```sh
bunker-storage schedule config/bunker.example.json --dry-run
```

Before execution, verify which Kopia repository is connected and explicitly
bind its identity to the primary target:

```sh
export BUNKER_KOPIA_TARGET_ID=primary-s3
bunker-storage schedule config/bunker.example.json
```

The environment value is an operator assertion, not cryptographic proof of
repository identity. Verify the connected repository endpoint and credentials
independently before setting it. Without this exact target confirmation, the
scheduler refuses to execute. The scheduler uses an exclusive process lock,
atomic state-file replacement, and an audit event for each primary snapshot.

**Important boundary:** this executor operates only on the one Kopia repository
already connected to the host. It does not switch repositories or copy to the
independent target. Such targets remain explicitly listed as pending. Do not
consider this a completed independent backup workflow. No systemd timer is
installed; a managed host scheduler must invoke the command.

## Audit journal

```sh
sudo install -d -m 0700 /var/lib/digital-bunker
sudo bunker-storage control audit-record backup_started --details '{"job":"company-nightly"}'
sudo bunker-storage control audit-verify
```

The journal uses restrictive file permissions, an exclusive advisory lock,
fsync, and a hash chain. It is tamper-evident, not tamper-proof: a privileged
attacker able to rewrite the file can recompute hashes. Export copies to a
separate append-only or offline system for stronger evidence.

## Retention and production gates

Retention is validated but never enforced or deleted. Before production:
provision real independent Kopia repositories with separate credentials; prove
failure-domain separation; add verified multi-repository replication; perform
isolated restore drills and measure RPO/RTO; test power loss, quorum loss, WAN
isolation, network partitions and fencing; export audit evidence off-host; and
complete security and capacity reviews. No production readiness is implied.
