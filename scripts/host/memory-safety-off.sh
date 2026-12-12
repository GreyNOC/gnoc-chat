#!/usr/bin/env bash
# Host memory safety, OFF. Reverses scripts/host/memory-safety-on.sh exactly.
# Run as: sudo bash scripts/host/memory-safety-off.sh   (KEEP_EARLYOOM=1 or KEEP_SWAP=1 to undo only one half)
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }

if [ "${KEEP_EARLYOOM:-0}" != 1 ]; then
  systemctl disable --now earlyoom 2>/dev/null || true
  [ -f /etc/default/earlyoom.greynoc-orig ] && mv /etc/default/earlyoom.greynoc-orig /etc/default/earlyoom
  apt-get remove -y earlyoom || true
fi

if [ "${KEEP_SWAP:-0}" != 1 ]; then
  swapoff /swap/swapfile 2>/dev/null || true
  sed -i '\|^/swap/swapfile |d' /etc/fstab
  rm -f /etc/sysctl.d/99-greynoc-memory-safety.conf
  sysctl -q vm.swappiness=60
  rm -f /swap/swapfile
  [ -d /swap ] && btrfs subvolume delete /swap || true
fi

echo "--- result"
swapon --show
sysctl vm.swappiness
systemctl is-active earlyoom || true
