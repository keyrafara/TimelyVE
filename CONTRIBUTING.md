# Working on TimelyVE

## Build and test

You need a stable Rust toolchain. A test takes no guest and no settings of your
computer, but some use `/run/timely`:

```bash
sudo install -d -o "$(id -un)" /run/timely
cargo test --locked
cargo build --release --locked
bash packaging/build-deb.sh build
```

The ISO is described in the [README](README.md#building-from-source). The panel
is part of `timely-daemon`: after a change in `src/assets`, build again, and
change the `?v=` of all files there, or browsers go on with the old ones.

Try changes in a virtual machine and not on a host in use: the daemon changes
bridges, `nftables` and `/etc`. A test needs the settings in place at its end, so
also restart the machine once.

## Where the parts are

| Part | What it does |
| --- | --- |
| `src/bin/timely_daemon.rs` | The API and most of its rules about who may do what. Runs as root on 127.0.0.1:85 |
| `src/bin/timely_proxy.rs` | HTTPS on port 8006, in front of the daemon |
| `timely_guests`, `timely_ha`, `timely_statd` | Start of guests with the host, high availability, measurements |
| `timely_installer.rs`, `installer/` | The installer, and how the ISO is made |
| `lxc.rs`, `ct_*.rs`, `first_ssh.sh` | Containers, their images, volumes and profiles, SSH at the first start |
| `kvm.rs` | Virtual machines |
| `network.rs`, `nat.rs`, `vmbr1.rs`, `guest_dhcp.rs`, `firewall.rs` | Networks, ports, DHCP, firewall |
| `storage*.rs`, `backup.rs`, `raid.rs`, `smb.rs`, `nas_files.rs` | Storage, backups, shares, the page Files |
| `auth.rs`, `access.rs`, `roles.rs`, `pools.rs`, `devices.rs`, `browsers.rs`, `login_limit.rs` | Users, tokens, roles and permissions, resource pools, sign-in, the devices that are signed in, and which ones are new |
| `private_net.rs` | Private networks of resource pools: bridge, addresses, DHCP and rules. The ports of their guests are in `nat.rs` |
| `lease.rs`, `ha.rs` | High availability. `lease.rs` has the rules about who may start a guest, tried with thousands of failures in its tests; `ha.rs` asks the other nodes, resets the watchdog and takes over guests |
| `cluster.rs`, `moving.rs`, `shared_files.rs` | Nodes, common settings, guests that move. `moving.rs` keeps note of a move, so that a power failure in between does not leave two of a guest |
| `speed.rs` | Speed limits of backups, restores and moves. A job has its limit in the task it runs in, and `timely pace` slows down programs that have no limit of their own |
| `incremental.rs` | Incremental backups of VMs. The whole disk is read and compared by the SHA-256 of its blocks; `.incremental` beside the backups holds the blocks. Its tests change, damage and remove things at random and compare every byte |
| `restore_test.rs` | Restores a backup into a temporary guest without a network, starts and removes it. What was begun is noted first, so that nothing stays after a crash |
| `quota.rs` | Limits of resource pools for CPU, RAM and disk. What makes a guest larger holds a `Room` until its settings are saved |
| `api_doc.rs`, `api_doc.txt`, `api_params.json` | The page API. A new route goes into `api_doc.txt`; `TIMELY_WRITE_API_PARAMS=1 cargo test api_doc` writes the parameters. A test fails when a route is missing |
| `state.rs` | Every file in `/etc/timely` is changed under its lock and saved as a whole |
| `src/assets/ui/` | The panel, plain JavaScript modules. `i18n.js` has the Indonesian texts, by their English ones |
| `packaging/timelyve/` | Units and scripts of the package |

Old settings have to work: a new field gets a default, and an update must not
restart or change a guest.

## Making a release

1. Set the version in `Cargo.toml` (then `cargo update -w`), `README.md`,
   `installer/build-timely-iso.sh`, `packaging/timelyve/DEBIAN/control`,
   `src/assets/index.html`, `ui/core.js`, `ui/views_node.js` and `src/kvm.rs`.
   `git grep` for the old one finds what is left.
2. Write what changes for people into the changelog in `packaging/build-deb.sh`.
3. Merge into the branch `TimelyVE`. **Tests** has to be green there.
4. Push the tag `timelyve-v<version>`. **Release TimelyVE** builds the `.deb`,
   the ISO and `SHA256SUMS`, and publishes them. Never move a published tag.
5. Run **Test a release** by hand with the new version and the one before. It
   takes the published files, updates Debian 13 and Ubuntu 24.04 with a running
   container and running VMs, and installs the ISO with BIOS and UEFI. Only then
   tell people to install it.
6. Set the versions in `release-test.yml` to the new ones.

On a working branch `claude/**`, **Test a release** also runs when it or its
scripts change: with a package built from that branch. An ISO is made of it and
installed as well when the message of the last commit has "Test the ISO".
It also signs in with Chrome (`test-login.py`) and tries RAID, ZFS and LVM on
virtual disks (`test-disks.sh`), and works with API tokens that have a permission
for one resource pool only (`test-pool.py`). One host has a firewall that refuses
at its end, as Oracle Cloud delivers them, before the panel is installed.
`packaging/test-release.sh` runs on your computer as well, best with KVM.

**Test a cluster** (`test-cluster.sh`, `test-cluster.py`) has three hosts and a
fourth machine with their storage, and signs in with a real LDAP server and a real
OpenID Connect server (`test-realms.py`). It runs when it or the code of high
availability and of moves changes, and by hand.

**Test backups** (`test-backup.py`) makes and restores backups with a speed limit and
compares the disks, tries incremental backups with damaged and missing parts,
schedules of which one guest or the remote storage fails, and restore tests, also
when the panel is killed in the middle of one. It runs when it or the code for backups changes.

## Never tested

Nobody has tried these for real, or not since they were written. Say so when you
change them, and take a result as news:

- clusters and high availability on real hardware; in virtual machines they are tried
- Ceph, RBD and iSCSI storage, ZFS, LVM-thin and RAID on real disks, a network storage
  that disappears
- passing real devices to virtual machines
- certificates from the real Let's Encrypt, and sign-in with Active Directory
- shares opened from Windows, macOS and phones
- the ISO on real hardware, and with Secure Boot
- mail to real servers
- backups, moves and restore tests of VMs with an operating system that writes at
  that moment, and of disks with hundreds of gigabytes; the VMs of the tests are small
  and only read
- a speed limit for copies to S3, rclone and Proxmox Backup Server
