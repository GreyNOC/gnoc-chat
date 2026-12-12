#!/usr/bin/env bash
# Host memory safety, ON. Written 2026-12-09 after a jadx decompile plus live hunt lanes drove the
# no-swap host into a 26-minute page-cache thrash livelock (MemAvailable 17.3G -> 296M, commit 157%,
# page-in 2.5 GB/s, no OOM kill) that needed a hard reset.
# Adds: (1) a 16G btrfs swapfile at /swap/swapfile + swappiness 20, (2) earlyoom.
# Undo everything with scripts/host/memory-safety-off.sh. Run as: sudo bash scripts/host/memory-safety-on.sh
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
SIZE="${SWAP_SIZE:-16g}"

# 1. swapfile on its own btrfs subvolume (a swapfile cannot live in a snapshotted subvolume)
if ! swapon --show=NAME --noheadings | grep -qx /swap/swapfile; then
  [ -d /swap ] || btrfs subvolume create /swap
  [ -f /swap/swapfile ] || btrfs filesystem mkswapfile --size "$SIZE" --uuid clear /swap/swapfile
  swapon /swap/swapfile
fi
grep -q '^/swap/swapfile ' /etc/fstab || echo '/swap/swapfile none swap defaults 0 0  # greynoc memory-safety 2026-12-09' >> /etc/fstab
echo 'vm.swappiness=20  # greynoc memory-safety 2026-12-09' > /etc/sysctl.d/99-greynoc-memory-safety.conf
sysctl -q -p /etc/sysctl.d/99-greynoc-memory-safety.conf

# 2. earlyoom: kill the biggest offender (java/chromium first) before the desktop locks up.
# Acts only when BOTH available RAM < 5% AND free swap < 10%. Never targets the desktop, sshd or claude.
apt-get install -y earlyoom
[ -f /etc/default/earlyoom.greynoc-orig ] || cp /etc/default/earlyoom /etc/default/earlyoom.greynoc-orig
cat > /etc/default/earlyoom <<'EOF'
# greynoc memory-safety 2026-12-09 (original saved as /etc/default/earlyoom.greynoc-orig)
EARLYOOM_ARGS="-m 5 -s 10 -r 3600 --prefer (^|/)(java|jadx|chrome|chromium|headless_shell|ollama)$ --avoid (^|/)(kwin_wayland|kwin_wayland_wrapper|plasmashell|Xwayland|sddm|sshd|systemd|pipewire|wireplumber|claude)$"
EOF
systemctl enable --now earlyoom
systemctl restart earlyoom

echo "--- result"
swapon --show
sysctl vm.swappiness
systemctl is-active earlyoom
