# TimelyVE

**Timely Cloud hypervisor panel — KVM/QEMU virtual machines and LXC
containers with a built-in NAS, written in Rust for Debian 13 and Ubuntu
hosts.**

TimelyVE is the engine behind the Timely Cloud panel: an ultra-lightweight
virtualization platform (~150–250 MB RAM idle) with a responsive web
console on `https://<host>:8006`, designed for homelabs, mini PCs, home
servers, and cloud VPS hosts (Oracle, Azure, and similar).

## Features

- **Virtualization:** KVM/QEMU VMs (SeaBIOS/OVMF UEFI, cloud-init,
  snapshots, clones, templates, SPICE and noVNC consoles, ESXi import)
  and unprivileged LXC containers with one-click templates.
- **Ready-to-use guests:** new containers come up with SSH enabled and
  root password login from the creation wizard; guest identity reports
  the Timely Cloud host.
- **NAT Gateway:** shared public IPv4 with per-guest port forwarding and
  one-click full port packs (SSH, app ports, Minecraft Java/Bedrock),
  with CGNAT detection for home connections.
- **Backups:** scheduled backups with SHA-256 verification, retention,
  restore drills, and failure/overdue alerting.
- **Security:** Argon2id authentication, WebAuthn/FIDO2 and TOTP
  two-step login, RBAC, API tokens, nftables firewall, node power
  actions guarded by type-the-node-name confirmation.
- **Storage & NAS:** directory/NFS/CIFS/ZFS/LVM-thin pools, mdadm/Btrfs/
  ZFS RAID, S.M.A.R.T monitoring, Samba shares.
- **Console:** real PTY web shell and container console with selection
  copy, mobile layout, and light/dark design system.
- **Guest networking:** isolated guest bridge with NAT IPv4 and public
  IPv6 where the host connection provides it.

## Installation

### .deb (existing Debian 13 / Ubuntu host)

Download `timely-cloud_<version>_amd64.deb` from the
[GitHub Releases](https://github.com/yardanshaq/TimelyVE/releases) page,
verify it against `SHA256SUMS`, then:

```bash
sudo apt install ./timely-cloud_<version>_amd64.deb
```

The panel listens on `https://<host>:8006`. On first install a one-time
root password is generated and printed once by the package; change it
after first login.

Ubuntu hosts use netplan for guest bridges instead of ifupdown; the
package accepts `netplan.io` as the alternative dependency and skips
Debian-only setup there.

### .iso (fresh machine)

Download the Timely Cloud installer ISO from the same Releases page,
flash it to a USB drive (4 GB+), boot the target machine from it, and
follow the installer. Enable Intel VT-x / AMD-V in BIOS/UEFI and
disable Secure Boot first. Back up the target disk — installation
erases the selected OS disk.

After reboot the console shows the node IP; open
`https://<node-ip>:8006` and sign in as `root`.

## Requirements

- 64-bit x86_64 CPU with Intel VT-x or AMD-V
- 2 GB RAM minimum (4 GB+ recommended)
- 16 GB+ system disk
- Ethernet recommended; guest bridges are configured automatically

## Updates

TimelyVE updates ship as new Timely Cloud releases (.deb / .iso) from
this repository. Install the newer .deb over the existing one; panel
data, guests, and configuration are preserved.

## License

TimelyVE is licensed under the
[GNU Affero General Public License v3.0 (AGPL-3.0)](LICENSE).
