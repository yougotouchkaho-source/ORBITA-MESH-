# Digital Bunker control plane

The control plane is deliberately declarative and fail-closed. It validates a
secret-free JSON topology, checks that each backup job includes a target in a
separate failure domain, validates retention numbers, and maintains a local
SHA-256 chained JSONL operator journal.

## Validate a topology

```sh
bunker-storage control validate config/bunker.example.json
```

The example is illustrative only. Replace paths and failure-domain labels with
verified physical and administrative boundaries. A label is an operator claim;
the validator cannot prove that two systems are physically independent.

## Operator journal

```sh
sudo install -d -m 0700 /var/lib/digital-bunker
sudo bunker-storage control audit-record backup_started --details '{"job":"company-nightly"}'
sudo bunker-storage control audit-verify
```

The journal uses restrictive file permissions, an exclusive advisory lock,
fsync, and a hash chain. It is tamper-evident, not tamper-proof: a privileged
attacker able to rewrite the file can recompute hashes. Export copies to a
separate append-only or offline system for stronger evidence. Do not place
credentials or personal data in event details. Keep the journal filesystem
healthy and monitor free space.

## Scheduling and retention boundary

This release does not install timers, trigger jobs, synchronize repositories,
delete snapshots, or enforce retention. The `schedule` field is a declaration
for a future scheduler adapter, not an active schedule. Retention values are
validated only. Before enabling execution, add per-job locking, missed-run
handling, jitter, bandwidth limits, retry budgets, idempotency, independent
target credentials, and operator approval for destructive changes.

## Production acceptance still required

- Provision real Kopia repositories and independent targets with separate
  administrative credentials and tested TLS.
- Prove failure-domain independence rather than relying on labels.
- Run restore drills in isolated clean-room hosts and measure RPO/RTO.
- Test power loss, quorum loss, WAN isolation, network partitions and fencing.
- Export audit evidence off-host and test tamper detection/recovery.
- Complete security review, capacity tests and hardware-specific validation.

No production readiness is implied by passing configuration validation.
