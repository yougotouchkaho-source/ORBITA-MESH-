# Digital Bunker infrastructure foundation — Proxmox

This directory defines the first infrastructure layer for the Digital Bunker.
It is an implementation blueprint and a non-destructive readiness checker, not
a claim that a physical cluster has been deployed or validated.

## Target topology

- 3 Proxmox VE voting nodes, each with local boot media and redundant network links.
- A separate quorum device (QDevice) on an independent failure domain when the
  design requires it; never place it inside the same host being protected.
- Shared/distributed VM storage designed and tested for the required failure
  domain (Ceph is a possible option, not a mandatory default).
- A separate Proxmox Backup Server (PBS), preferably with an independently
  powered and physically isolated backup target.
- UPS units with network management and tested graceful-shutdown policy.
- Separate management, storage, backup, and workload networks; explicit firewall
  rules between them.
- Local DNS, NTP, package mirror, container/image registry, and documentation
  so operations do not depend on public internet access.

## Failure-domain rules

1. A 3-voter cluster normally retains quorum after one voter is lost; loss of
   two voters loses quorum. Do not promise safe automatic writes after quorum loss.
2. HA restart is not zero-downtime failover. A VM may restart elsewhere only
   when its storage and fencing requirements are satisfied.
3. Storage redundancy must be sized independently from compute redundancy.
   Three replicas do not imply safety after arbitrary correlated failures.
4. A backup is not a replica. Keep PBS credentials and backup storage isolated
   from the production cluster's administrative credentials.
5. UPS runtime is finite. Shutdown ordering and battery thresholds must be
   measured against the actual load and tested with the actual UPS hardware.

## Rollout gates

- Gate A: inventory hardware, NICs, switches, UPS models, storage devices and
  independent power circuits.
- Gate B: build an isolated lab and verify quorum loss, node fencing, VM restart,
  storage degradation, network partition and recovery.
- Gate C: configure PBS on a separate failure domain; run restore drills into
  an isolated network and verify application-level consistency.
- Gate D: disconnect WAN and prove local DNS, NTP, package/image distribution,
  authentication dependencies and operator documentation still work.
- Gate E: perform controlled UPS battery tests and confirm safe shutdown/restart.
- Gate F: conduct a security exercise with immutable/offline backup credentials
  and a clean-room restore.

## Safety

Do not run automation that changes quorum, storage, fencing, firewall or power
settings until the hardware topology and recovery procedure have been reviewed.
The accompanying checker is read-only. It reports evidence available on the
current node; it cannot prove the whole cluster is resilient.
