# Storage core implementation boundary

The `zhivaya_set.storage` package is an operator adapter, not a replacement for Kopia or SeaweedFS.

## Implemented
- Kopia CLI calls without a shell, bounded timeouts and credential-output redaction.
- Repository status, snapshot inventory, explicit snapshot creation and opt-in content verification.
- HTTPS-only, certificate-verified, read-only probes for SeaweedFS master and S3 gateway.
- Unit tests with mocked process and HTTP boundaries.

## Not automated
- Provisioning SeaweedFS masters, filers, volumes or S3 identities.
- Creating Kopia repositories or injecting credentials.
- Retention changes, deletion, pruning, repository sync or automatic restore.
- UPS shutdown or infrastructure reconfiguration.

## Production acceptance gates
Deploy SeaweedFS across independent hardware/power/network failure domains; configure TLS, least-privilege S3 identities and secret management; test backups and isolated restores; prove a second copy survives loss/compromise of the primary cluster; measure RPO/RTO, capacity and throughput. Until then, this is not production-ready.
