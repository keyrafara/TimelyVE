#!/usr/bin/env bash
# Tests a package on three hosts in one cluster, each a virtual machine, with a
# fourth one that has the common storage:
#
#   test-cluster.sh PACKAGE.deb
#
# Joining, common settings, guests that move, replication, and high availability
# when a host loses its power or its network. Above all: that a guest never runs
# twice. What is tried is in test-cluster.py.
#
# WORK is the folder for its files. IMAGE_DEBIAN and IMAGE_UBUNTU take images
# that are there already. SLOW multiplies all times, for a computer without KVM.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
WORK="${WORK:-build/test-cluster}"
PORT="${PORT:-2320}"
export SLOW="${SLOW:-1}"
DEB="$(realpath "$1")"
mkdir -p "$WORK"
WORK="$(cd "$WORK" && pwd)"
export WORK PORT

fail() { echo "FAIL  $*"; exit 1; }

image() {
  curl -fsSL --retry 3 -o "$WORK/$2" "$1/$2"
  curl -fsSL --retry 3 "$1/$3" | grep -E " [*]?$2\$" | (cd "$WORK" && "$4" -c -) || fail "checksum of $2"
}
if [ -z "${IMAGE_DEBIAN:-}" ]; then
  image https://cloud.debian.org/images/cloud/trixie/latest debian-13-genericcloud-amd64.qcow2 SHA512SUMS sha512sum
  IMAGE_DEBIAN="$WORK/debian-13-genericcloud-amd64.qcow2"
fi
if [ -z "${IMAGE_UBUNTU:-}" ]; then
  image https://cloud-images.ubuntu.com/noble/current noble-server-cloudimg-amd64.img SHA256SUMS sha256sum
  IMAGE_UBUNTU="$WORK/noble-server-cloudimg-amd64.img"
fi

# A small system for the container, checked in the same way.
if [ ! -s "$WORK/container.tar.gz" ]; then
  base=https://images.linuxcontainers.org
  path="$(curl -fsSL --retry 3 "$base/meta/1.0/index-system" | grep '^alpine;3\.[0-9]*;amd64;default;' | sort -t';' -k2,2V | tail -1 | cut -d';' -f6)"
  curl -fsSL --retry 3 -o "$WORK/rootfs.tar.xz" "$base$path/rootfs.tar.xz"
  [ "$(curl -fsSL --retry 3 "$base${path}SHA256SUMS" | awk '$2 ~ /rootfs.tar.xz$/ {print $1}')" = "$(sha256sum "$WORK/rootfs.tar.xz" | cut -d' ' -f1)" ] || fail "checksum of the container image"
  xz -dc "$WORK/rootfs.tar.xz" | gzip -1 > "$WORK/container.tar.gz"
fi

[ -e "$WORK/key" ] || ssh-keygen -q -t ed25519 -N '' -f "$WORK/key"
cp "$DEB" "$WORK/new.deb"

# n0 has the storage, n1 is Debian, n2 and n3 are Ubuntu. The second network card
# is the one of the cluster.
for n in 0 1 2 3; do
  image="$IMAGE_UBUNTU"
  [ $n != 1 ] || image="$IMAGE_DEBIAN"
  rm -f "$WORK/n$n.qcow2"
  qemu-img create -q -f qcow2 -b "$(realpath "$image")" -F qcow2 "$WORK/n$n.qcow2" 20G
  cat > "$WORK/user-data" <<END
#cloud-config
hostname: n$n
disable_root: false
users:
  - name: root
    ssh_authorized_keys: ["$(cat "$WORK/key.pub")"]
write_files:
  - path: /etc/systemd/system/cluster-net.service
    content: |
      [Unit]
      Before=network-online.target timely-daemon.service
      [Service]
      Type=oneshot
      RemainAfterExit=yes
      ExecStart=/bin/sh -c 'c=\$(grep -il 52:54:00:77:00:0$n /sys/class/net/*/address | cut -d/ -f5); ip link add vmbr0 type bridge; ip link set \$c master vmbr0 up; ip addr add 192.168.77.1$n/24 dev vmbr0; ip link set vmbr0 up'
      [Install]
      WantedBy=multi-user.target
runcmd:
  - systemctl enable --now cluster-net.service
END
  cloud-localds "$WORK/seed$n.img" "$WORK/user-data"
done

exec python3 "$HERE/test-cluster.py"
