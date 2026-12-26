# Kopia + SeaweedFS operational runbook

Status: operator runbook template. No real endpoints or credentials are configured.

## Read-only checks
On a host with Kopia installed and connected to its repository:

```sh
bash scripts/check-kopia-backups.sh
bash scripts/check-kopia-backups.sh --verify-percent 1
```

Full content verification (plan bandwidth and storage I/O first):

```sh
bash scripts/check-kopia-backups.sh --verify-percent 100
```

SeaweedFS endpoint reachability:

```sh
SEAWEEDFS_MASTER_URL=https://master.internal:9333 \
SEAWEEDFS_S3_ENDPOINT=https://s3.internal:8333 \
bash scripts/check-seaweedfs-health.sh
```

The endpoint script does not authenticate, validate bucket permissions, inspect every cluster member, or prove durability.

## Snapshot and restore drill
1. Select a non-production test directory.
2. Create a snapshot: `kopia snapshot create /path/to/test-data`.
3. Confirm it appears in `kopia snapshot list`.
4. Run sampled or full verification.
5. Restore to a new, empty, isolated destination; never overwrite production.
6. Compare file counts, sizes and cryptographic hashes against the source.
7. Record duration, errors, RPO/RTO and operator/key dependencies.
8. Remove temporary restored test data only after evidence is retained and the exact target is confirmed.

## Independent copy
Maintain a second repository/copy in a different administrative and physical failure domain. A second bucket or volume inside the same SeaweedFS cluster is not independent protection. Kopia supports repository synchronization to S3-compatible destinations; review credentials, retention and deletion behavior before enabling it. Do not enable destination deletion without a separate destructive-action review.

## Incident recovery order
1. Isolate compromised production credentials and hosts.
2. Preserve logs; do not run cleanup/maintenance against a potentially compromised repository.
3. Establish a clean recovery host and trusted Kopia binary.
4. Retrieve repository credentials/passwords through the break-glass process.
5. Connect to the independent copy, not the potentially compromised primary cluster.
6. Restore into an isolated network and scan/validate recovered data.
7. Reconnect services only after owner approval.

No automated restore, deletion, retention expiry, repository sync or power shutdown is performed by these scripts.
