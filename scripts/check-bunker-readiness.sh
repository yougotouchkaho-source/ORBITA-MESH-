#!/usr/bin/env bash
# Read-only evidence collector for a Proxmox VE node.
# It does not modify cluster, storage, network, backup or power settings.
set -u

section() { printf '\n=== %s ===\n' "$1"; }
have() { command -v "$1" >/dev/null 2>&1; }

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Run as root on a Proxmox VE node to collect complete evidence." >&2
  exit 2
fi

section "Host"
hostnamectl 2>&1 || true
uname -a
uptime

section "Cluster quorum"
if have pvecm; then pvecm status 2>&1 || true; else echo "pvecm: NOT INSTALLED"; fi

section "HA manager"
if have ha-manager; then ha-manager status 2>&1 || true; else echo "ha-manager: NOT INSTALLED"; fi

section "Storage"
if have pvesm; then pvesm status 2>&1 || true; else echo "pvesm: NOT INSTALLED"; fi
if have ceph; then ceph -s 2>&1 || true; else echo "Ceph CLI: not installed"; fi

section "Time synchronization"
timedatectl status 2>&1 || true

section "Network links"
ip -brief link 2>&1 || true
ip -brief address 2>&1 || true
ip route 2>&1 || true

section "UPS tooling"
if have upsc; then
  echo "NUT client available. Configured UPS targets are intentionally not queried here."
else
  echo "NUT client (upsc): NOT INSTALLED"
fi

section "Backup client"
if have proxmox-backup-client; then
  proxmox-backup-client version 2>&1 || true
else
  echo "Proxmox Backup Client: NOT INSTALLED"
fi

section "Result"
echo "Evidence collection finished. This is not a pass/fail certification."
echo "A single-node report cannot prove cluster quorum, fencing, restore integrity,"
echo "WAN independence, UPS runtime, or resilience to correlated failures."
