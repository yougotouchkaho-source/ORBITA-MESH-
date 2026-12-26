# Four required Digital Bunker failure scenarios

Status: requirements and evidence plan. No physical deployment or live failure
test has been performed by this repository change.

## 1. Loss of external internet

Required local dependencies:
- Local DNS resolvers and authoritative records for internal services.
- Local NTP source with holdover strategy.
- Local package mirror and container/image registry.
- Local identity/authentication path for emergency accounts.
- Offline copies of runbooks, firmware, installation media and recovery keys.

Acceptance test: disconnect every WAN uplink while preserving the internal
network. Verify operator login, name resolution, time, application access,
package/image retrieval and recovery workflows. Record every unexpected WAN
dependency. Restore WAN only after documenting the result.

## 2. Loss of a physical server

Required:
- At least three voting cluster members for a conventional three-voter quorum.
- Tested fencing/watchdog behavior and independent management path.
- VM storage that remains available after the specific node failure.
- HA groups and resource priorities designed around actual capacity.

Acceptance test: in a lab, remove one node using the documented failure
procedure. Verify quorum, fencing, VM restart, data consistency and service
recovery time. Separately test a network partition. Never simulate fencing on
production without an approved maintenance window and recovery operator.

## 3. Loss of electrical power

Required:
- UPS sized from measured watts and required runtime, not VA marketing figures.
- Network-managed UPS or reliable NUT integration.
- Staged shutdown: workloads, storage, cluster nodes; preserve a management
  path until shutdown is complete.
- BIOS/UEFI restore-after-AC-loss policy, tested on each server model.
- Independent power circuits where available.

Acceptance test: controlled battery test under representative load. Verify
notifications, shutdown thresholds, ordering, clean filesystem recovery and
automatic startup after power returns. A UPS cannot protect against a prolonged
outage after its battery is exhausted.

## 4. Cyberattack or destructive data loss

Required:
- PBS or equivalent backup target outside the production cluster's admin
  boundary.
- Separate credentials, MFA, restricted backup deletion, and immutable/offline
  copies where supported by the selected storage.
- Encrypted backups with separately escrowed recovery keys.
- Regular restore drills into an isolated clean-room network.
- Monitoring and audit logs exported to a separate trust boundary.

Acceptance test: assume production administrator credentials are compromised.
Demonstrate that the attacker cannot erase every backup. Restore a representative
VM and its application data into an isolated network, scan it, and verify
application-level consistency before reconnection.

## Current implementation boundary

This repository provides a read-only Proxmox evidence collector and an Ansible
read-only preflight. It does not configure HA, fencing, Ceph, PBS immutability,
UPS shutdown, firewall rules or local mirrors automatically. Those actions are
hardware- and topology-dependent and must not be guessed by generic automation.
