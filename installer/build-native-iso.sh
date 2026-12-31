#!/usr/bin/env bash
set -euo pipefail
# shellcheck source=installer/image-secrets.sh
. "$(dirname "$(readlink -f "$0")")/image-secrets.sh"
# shellcheck source=installer/image-mounts.sh
. "$(dirname "$(readlink -f "$0")")/image-mounts.sh"

# TimelyVE Native Offline SquashFS ISO Builder (100% Proxmox-free, Debian 13 + KVM/QEMU + LXC + Rust)
VERSION="${1:-0.2.0}"
DEB_PATH="${2:-build/timelyve.deb}"
INSTALLER_BIN="${3:-build/timely-installer}"
OUT_DIR="${4:-build}"

if [ "$(id -u)" -ne 0 ]; then
  echo "Error: build-native-iso.sh must run as root." >&2
  exit 1
fi

WORK_DIR=$(mktemp -d /tmp/timely-native-iso-XXXXXX)
ISO_ROOT="${WORK_DIR}/iso"
BASE_ROOT="${WORK_DIR}/base-rootfs"
LIVE_ROOT="${WORK_DIR}/live-rootfs"

cleanup() {
  # What cannot be unmounted is left there, with a message.
  remove_root "$WORK_DIR" || true
}
trap cleanup EXIT

mkdir -p "${ISO_ROOT}/live" "${ISO_ROOT}/boot/grub" "$OUT_DIR"

mount_chroot() {
  local root="$1"
  mount --bind "$root" "$root"
  mount --make-rprivate "$root"
  chmod 1777 "${root}/tmp"
  mkdir -p "${root}/run" "${root}/dev/shm" "${root}/etc/initramfs-tools/conf.d"
  touch "${root}/etc/fstab"
  ln -sf /proc/self/mounts "${root}/etc/mtab"
  echo "RESUME=none" > "${root}/etc/initramfs-tools/conf.d/resume"
  mount --bind /dev "${root}/dev"
  mount --bind /dev/pts "${root}/dev/pts"
  mount -t tmpfs tmpfs "${root}/dev/shm"
  mount -t proc proc "${root}/proc"
  mount -t sysfs sysfs "${root}/sys"
  mount -t tmpfs tmpfs "${root}/run"
  cat <<'EOF' > "${root}/usr/sbin/policy-rc.d"
#!/bin/sh
exit 101
EOF
  chmod 0755 "${root}/usr/sbin/policy-rc.d"
}

umount_chroot() {
  local root="$1"
  rm -f "${root}/usr/sbin/policy-rc.d"
  unmount_below "$root"
}

if [ ! -f /usr/share/debootstrap/scripts/trixie ]; then
  ln -sf /usr/share/debootstrap/scripts/sid /usr/share/debootstrap/scripts/trixie
fi

echo "=== [1/4] Bootstrapping TimelyVE Native Base OS (Debian 13 + KVM/QEMU + LXC, NO Proxmox) ==="
debootstrap --arch=amd64 trixie "$BASE_ROOT" http://deb.debian.org/debian
cat <<'EOF' > "${BASE_ROOT}/etc/apt/sources.list"
deb http://deb.debian.org/debian trixie main contrib non-free-firmware
deb http://deb.debian.org/debian trixie-updates main contrib non-free-firmware
deb http://security.debian.org/debian-security trixie-security main contrib non-free-firmware
EOF
echo 'Acquire::ForceIPv4 "true";' > "${BASE_ROOT}/etc/apt/apt.conf.d/99force-ipv4"
echo "timelyve" > "${BASE_ROOT}/etc/hostname"
cat <<'EOF' > "${BASE_ROOT}/etc/hosts"
127.0.0.1 localhost
127.0.1.1 timelyve.local timelyve
EOF

mount_chroot "$BASE_ROOT"

chroot "$BASE_ROOT" /bin/bash -e <<'CHROOT_BASE'
export DEBIAN_FRONTEND=noninteractive
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C.UTF-8
export LANG=C.UTF-8
apt-get update
apt-get install -y --no-install-recommends \
  linux-image-amd64 linux-headers-amd64 build-essential dkms zfs-dkms zfsutils-linux zfs-initramfs \
  initramfs-tools zstd xz-utils bzip2 busybox e2fsprogs \
  ca-certificates curl wget gnupg rsync jq openssh-server sudo iproute2 ifupdown2 isc-dhcp-client bridge-utils \
  grub-common grub2-common grub-pc-bin grub-efi-amd64-bin efibootmgr \
  qemu-system-x86 qemu-utils novnc libjs-xterm ovmf swtpm swtpm-tools lxc lxcfs uidmap nftables genisoimage openssl pciutils usbutils nfs-common cifs-utils \
  smartmontools hdparm mdadm lvm2 thin-provisioning-tools btrfs-progs xfsprogs ntfs-3g samba lzop

KVER=$(ls /lib/modules | sort -V | tail -n1)
dkms autoinstall -k "$KVER"
find "/lib/modules/${KVER}" -name 'zfs.ko*' | grep -q .
update-initramfs -u -k "$KVER"

mkdir -p /etc/ssh/sshd_config.d
echo "PermitRootLogin yes" > /etc/ssh/sshd_config.d/99-timely-root.conf
CHROOT_BASE

cp "$DEB_PATH" "${BASE_ROOT}/tmp/timelyve.deb"
chroot "$BASE_ROOT" /bin/bash -e <<'CHROOT_TIMELY'
export DEBIAN_FRONTEND=noninteractive
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
apt-get install -y /tmp/timelyve.deb
rm -f /tmp/timelyve.deb
apt-get clean
rm -rf /var/lib/apt/lists/* /tmp/* /var/tmp/*
CHROOT_TIMELY

umount_chroot "$BASE_ROOT"

echo "=== [2/4] Compressing Ultra-Lightweight Base Image ==="
scrub_image_secrets "$BASE_ROOT"
# Not in /live: the live system stacks every image in there, and the one that
# is last in the alphabet would hide the installer.
mkdir -p "${ISO_ROOT}/timelyve"
unmount_below "$BASE_ROOT"
mksquashfs "$BASE_ROOT" "${ISO_ROOT}/timelyve/base.squashfs" -comp zstd -b 1M -noappend
assert_image_has_no_host "${ISO_ROOT}/timelyve/base.squashfs"
assert_image_has_no_secrets "${ISO_ROOT}/timelyve/base.squashfs"
remove_root "$BASE_ROOT"

echo "=== [3/4] Bootstrapping Live Installer Environment (Graphical GUI Installer) ==="
debootstrap --arch=amd64 trixie "$LIVE_ROOT" http://deb.debian.org/debian
cat <<'EOF' > "${LIVE_ROOT}/etc/apt/sources.list"
deb http://deb.debian.org/debian trixie main contrib non-free-firmware
deb http://deb.debian.org/debian trixie-updates main contrib non-free-firmware
deb http://security.debian.org/debian-security trixie-security main contrib non-free-firmware
EOF
echo 'Acquire::ForceIPv4 "true";' > "${LIVE_ROOT}/etc/apt/apt.conf.d/99force-ipv4"
echo "timely-installer" > "${LIVE_ROOT}/etc/hostname"

mount_chroot "$LIVE_ROOT"

chroot "$LIVE_ROOT" /bin/bash -e <<'CHROOT_LIVE'
export DEBIAN_FRONTEND=noninteractive
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C.UTF-8
export LANG=C.UTF-8
apt-get update
apt-get install -y --no-install-recommends \
  zstd busybox e2fsprogs lvm2 thin-provisioning-tools xfsprogs btrfs-progs \
  linux-image-amd64 linux-headers-amd64 build-essential dkms zfs-dkms zfsutils-linux efibootmgr \
  initramfs-tools parted dosfstools \
  squashfs-tools util-linux eject iproute2 kbd ncurses-term tzdata \
  live-boot \
  xserver-xorg-core xserver-xorg-video-fbdev xserver-xorg-video-vesa \
  xserver-xorg-input-libinput xinit openbox chromium fonts-dejavu-core
KVER=$(ls /lib/modules | sort -V | tail -n1)
dkms autoinstall -k "$KVER"
find "/lib/modules/${KVER}" -name 'zfs.ko*' | grep -q .
update-initramfs -u -k "$KVER"
apt-get clean
rm -rf /var/lib/apt/lists/* /tmp/* /var/tmp/*
CHROOT_LIVE

umount_chroot "$LIVE_ROOT"

install -m 0755 "$INSTALLER_BIN" "${LIVE_ROOT}/usr/bin/timely-installer"

cat <<'EOF' > "${LIVE_ROOT}/usr/local/bin/timely-kiosk"
#!/bin/sh
openbox &
sleep 1
exec chromium --kiosk --no-sandbox --disable-gpu --noerrdialogs --disable-infobars \
  --disable-session-crashed-bubble --window-size=1280,800 http://127.0.0.1:8090
EOF
chmod 0755 "${LIVE_ROOT}/usr/local/bin/timely-kiosk"

cat <<'EOF' > "${LIVE_ROOT}/usr/local/bin/timely-installer-launch"
#!/bin/sh
/usr/bin/timely-installer >/var/log/timely-installer-web.log 2>&1 &
sleep 2
exec xinit /usr/local/bin/timely-kiosk -- :0 vt1
EOF
chmod 0755 "${LIVE_ROOT}/usr/local/bin/timely-installer-launch"

mkdir -p "${LIVE_ROOT}/etc/systemd/system/getty@tty1.service.d"
cat <<'EOF' > "${LIVE_ROOT}/etc/systemd/system/getty@tty1.service.d/override.conf"
[Service]
ExecStart=
ExecStart=-/usr/local/bin/timely-installer-launch
Environment=TERM=xterm-256color
StandardInput=tty
StandardOutput=tty
StandardError=tty
TTYPath=/dev/tty1
TTYReset=yes
TTYVHangup=yes
Restart=always
EOF

cp "${LIVE_ROOT}"/boot/vmlinuz-* "${ISO_ROOT}/live/vmlinuz"
cp "${LIVE_ROOT}"/boot/initrd.img-* "${ISO_ROOT}/live/initrd.img"

scrub_image_secrets "$LIVE_ROOT"
unmount_below "$LIVE_ROOT"
mksquashfs "$LIVE_ROOT" "${ISO_ROOT}/live/filesystem.squashfs" -comp zstd -b 1M -noappend
assert_image_has_no_host "${ISO_ROOT}/live/filesystem.squashfs"
assert_image_has_no_secrets "${ISO_ROOT}/live/filesystem.squashfs"
remove_root "$LIVE_ROOT"

echo "=== [4/4] Building Hybrid BIOS+UEFI Bootable ISO ==="
cat <<'EOF' > "${ISO_ROOT}/boot/grub/grub.cfg"
set default=0
set timeout=5
set color_normal=light-gray/black
set color_highlight=black/light-cyan

menuentry "Install TimelyVE Native (Graphical GUI Installer)" {
    linux /live/vmlinuz boot=live quiet splash
    initrd /live/initrd.img
}
EOF

OUT_ISO="${OUT_DIR}/timelyve-${VERSION}-amd64.iso"
VOL_ID=$(echo "TIMELY_NATIVE_${VERSION}" | tr '[:lower:]+.-' '[:upper:]___' | cut -c1-32)

grub-mkrescue -o "$OUT_ISO" "$ISO_ROOT" -- -volid "$VOL_ID"

(
  cd "$OUT_DIR"
  sha256sum "$(basename "$OUT_ISO")" > SHA256SUMS
)

ls -lh "$OUT_ISO" "${OUT_DIR}/SHA256SUMS"
