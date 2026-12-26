# Digital Bunker storage layer: Kopia + SeaweedFS

Status: integration design only. No storage cluster, credentials, buckets, or backup schedule have been provisioned.

## Responsibilities
- **SeaweedFS**: distributed file/object storage with an S3-compatible endpoint.
- **Kopia**: encrypted incremental snapshots, deduplication, retention and restore.
- **Independent recovery copy**: a separately administered physical/storage failure domain. A second bucket in the same SeaweedFS cluster is NOT independent protection.

## Data path
1. Production hosts create snapshots with Kopia.
2. Kopia writes its encrypted repository to a dedicated SeaweedFS S3 bucket.
3. A separate process copies/synchronizes the repository to an independently administered target.
4. Operators verify snapshots and restore into an isolated recovery target.

Kopia repository encryption and SeaweedFS server-side encryption are separate controls. Store Kopia passwords and S3 credentials in a secret manager. Never commit secrets or place them in shell history.

## SeaweedFS production requirements
The single-node `weed mini` quick-start is evaluation-only, not a production bunker. A production design must include:
- Multiple masters with tested quorum behavior.
- Filer metadata storage with its own backup/recovery procedure.
- Volume servers across independent hosts, racks and power domains.
- S3 gateway with explicit identities and least-privilege bucket permissions.
- TLS on every network path; no public management endpoints.
- Replication/erasure coding sized for actual failure domains and capacity.
- Monitoring of master, filer, volume and S3 gateway health, disk capacity and replication.

SeaweedFS replication is not a substitute for snapshots or offline backups.

## Connect Kopia to SeaweedFS S3
Create the bucket and a dedicated least-privilege identity first. Then create a Kopia S3 repository (replace placeholders; do not paste real secrets into shared logs):

```sh
kopia repository create s3 \
  --bucket=BUCKET_NAME \
  --endpoint=https://S3_GATEWAY_FQDN:8333 \
  --region=us-east-1 \
  --access-key=ACCESS_KEY_ID \
  --secret-access-key=SECRET_ACCESS_KEY
```

Kopia prompts for a repository password. Store it separately from S3 credentials. Do not disable TLS verification in production. Validate compatibility with the chosen SeaweedFS release in a lab.

## Verification and recovery
- `kopia repository status`: local client connection status, not proof of restore.
- `kopia snapshot list`: inventory snapshots.
- `kopia snapshot verify --verify-files-percent=1`: sampled content verification.
- `kopia snapshot verify --verify-files-percent=100`: full content verification; plan bandwidth and I/O.
- The strongest test is a restore into an isolated target followed by application-level validation.

Never restore over production paths during a drill.

## Rollout gates
1. Lab-test loss of each master, filer, volume server, gateway, network link and power domain.
2. Test S3 identities, bucket isolation and denied destructive actions.
3. Create a Kopia repository; test snapshot, list, verify and restore.
4. Copy the repository to a separate trust/failure domain; prove recovery with primary SeaweedFS unavailable.
5. Measure throughput, RPO, RTO, capacity growth and recovery-key custody.
6. Only then approve production data onboarding.

This layer is not production-validated until these gates are completed.
