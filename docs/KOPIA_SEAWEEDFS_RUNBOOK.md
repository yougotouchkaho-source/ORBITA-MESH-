# Kopia + SeaweedFS operational runbook

Status: operator runbook template. No real endpoints or credentials are configured.

## Install and configure
Install Kopia on the backup host using its official release/package instructions.
Deploy SeaweedFS separately; create a dedicated S3 bucket and least-privilege
identity. Configure Kopia's S3 repository interactively on the host. Keep
repository password and S3 credentials in a secret manager, never in this repo.

Example command shape (replace all placeholders):
```sh
kopia repository create s3 --bucket=BUCKET_NAME \
  --endpoint=https://S3_GATEWAY_FQDN:8333 --region=us-east-1
```
Supply credentials using Kopia's supported secure prompt/environment mechanism
for the installed release. Do not disable TLS certificate verification.

## CLI operations
After installing this project (`pip install -e .`), use:

```sh
bunker-storage status
bunker-storage snapshot /srv/data --description "nightly"
bunker-storage verify --percent 1
```

The status command reads Kopia repository status and snapshot inventory, then
optionally probes HTTPS endpoints from `SEAWEEDFS_MASTER_URL` and
`SEAWEEDFS_S3_ENDPOINT`. Probes are unauthenticated reachability checks only.
Verification downloads and reads repository content; schedule it with suitable
bandwidth and I/O capacity. Use `--percent 100` for full verification.

## Snapshot and restore drill
1. Select a non-production test directory.
2. Create a snapshot with `bunker-storage snapshot /path/to/test-data`.
3. Confirm it appears in `bunker-storage status`.
4. Run sampled or full verification.
5. Restore using the Kopia restore procedure to a new, empty, isolated destination.
   Never overwrite production during a drill.
6. Compare file counts, sizes and cryptographic hashes against the source.
7. Record duration, errors, RPO/RTO and operator/key dependencies.

## Independent copy
Maintain a second repository/copy in a different administrative and physical
failure domain. A second bucket or volume inside the same SeaweedFS cluster is
not independent protection. Review synchronization, retention and deletion
behavior before enabling any automated copy. Keep destination deletion disabled
until a separate destructive-action review is approved.

## Incident recovery order
1. Isolate compromised production credentials and hosts.
2. Preserve logs; do not run cleanup/maintenance against a potentially compromised repository.
3. Establish a clean recovery host and trusted Kopia binary.
4. Retrieve repository credentials/passwords through the break-glass process.
5. Connect to the independent copy, not the potentially compromised primary cluster.
6. Restore into an isolated network and scan/validate recovered data.
7. Reconnect services only after owner approval.

No automated restore, deletion, retention expiry, repository sync or power
shutdown is performed by this integration.
