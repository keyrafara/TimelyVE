#!/usr/bin/env bash
# Build the TimelyVE .deb. Before 1.0.0 the package was called timely-cloud.
set -euo pipefail
cd "$(dirname "$0")/.."

OUT_DIR="${1:-build}"
VERSION="$(awk '/^Version:/{print $2}' packaging/timelyve/DEBIAN/control)"
export PATH="$HOME/.cargo/bin:$PATH"

echo "=== Building release binaries (TimelyVE ${VERSION}) ==="
if [ "${SKIP_CARGO:-0}" != "1" ]; then cargo build --release --bins; fi

STAGE="$(mktemp -d /tmp/timely-deb-XXXXXX)"
trap 'rm -rf "$STAGE"' EXIT
cp -a packaging/timelyve/. "$STAGE/"
mkdir -p "$STAGE/usr/bin" "$STAGE/usr/share/doc/timelyve"
for bin in timely timely-daemon timely-proxy timely-statd timely-ha timely-guests timely-installer; do
  install -m 0755 "target/release/$bin" "$STAGE/usr/bin/$bin"
done
install -m 0644 LICENSE "$STAGE/usr/share/doc/timelyve/copyright"
cat > "$STAGE/usr/share/doc/timelyve/changelog.Debian" <<EOF
timelyve (${VERSION}) trixie; urgency=medium

  * A message when somebody signs in with a device that is new to the account,
    over the webhook, Gotify or mail of the notifications. It says who, with
    what, from where and when. The first login of everybody after this update
    only notes the device. It can be switched off there.
  * Mail notifications work with a password that has spaces, quotes or
    backslashes, such as the app passwords of Gmail.
  * The download of a container template goes on when the browser is closed, and
    the template appears when it is complete.
  * New passwords of users, of root and of shares have at least 8 characters.
    Passwords that exist already keep working.
  * A new user and a new API token ask for the password again when the last
    login is more than 12 hours ago, also on another host of the cluster.
  * A permission on a resource pool, such as /pool/shop with PVEPoolAdmin, is
    enough to create, copy, restore, change and remove guests in that pool, for
    users and for API tokens. New guests are in the pool at once.
  * Resource pools can have limits for CPU, RAM and disk, storages and networks
    of their own, and private networks: guests there reach each other and the
    internet, not other pools, the host or its network.
  * Roles with privileges that you choose, and API tokens that have only their
    own permissions. The roles that exist work as before.
  * Datacenter > API lists all routes with their parameters and the privilege
    that each one needs.
  * High availability: a guest is taken over a minute after its node was heard for
    the last time, when more than half of the nodes agree and the watchdog of that
    node is armed. It needs three nodes or more. The watchdog can be switched off
    without a restart of the host, and an orderly shutdown stops guests first. The
    package corosync, if it is only installed, no longer keeps HA from working.
  * When a node of a cluster starts, LXC no longer starts containers with high
    availability by itself, which can belong to another node by now. On all other
    hosts containers start as before.
  * A watchdog that an earlier version used on a host without a cluster is switched
    off by the update, so that it does not restart the host.
  * Moving a guest to another node checks for its networks and storages there,
    takes public ports of private networks along, and survives a power failure on
    either side, also while a running VM changes over. Container names are unique in a cluster.
  * People who sign in with LDAP or OpenID Connect can get permissions, as
    name@realm, and groups fetched from the server count for them. OpenID Connect
    works with a CA of your own, ldap:// is encrypted, and a server that does not
    answer no longer keeps a login waiting.
  * A disk that is restored, copied or moved to ZFS or LVM waits for its new volume.
    Before, it could end up as a file in the memory of the host, and be lost when
    that stopped. If there is one like that, a notification says what to do.
  * Speed limits for backups, restores, replication and moving guests: one
    under Datacenter > Options, for every node of a cluster, and one for each job. There is none by default.
  * Incremental backups of VMs, if you choose them: only what changed since the last
    one is stored, each can be restored and removed by itself, and everything is
    read back and compared before a backup counts as made. The whole disk is still
    read. Full backups stay the default.
  * Backup schedules start by the clock of the host. Until now "02:00" meant UTC, so
    schedules that you have already run at another hour from now on, and one that was
    late does not move the next. Days, weeks and months of the retention follow that
    clock as well.
  * When a scheduled backup fails for one guest, only that guest is tried again every
    hour. Until now all others were backed up again as well, and their older backups
    were removed too early. A backup that could not be encrypted or copied to the
    remote storage is sent again, instead of making a new one.
  * A container that does not start again after a backup in stop mode, a replication
    and a job of a Proxmox Backup Server that fail are reported as notifications.
  * Stopping a VM by force ends when it has let go of its disks, so that it can be
    started or removed at once. Volumes that cannot be removed are named in the log.
  * Restore tests under Datacenter > Backup: on a schedule a backup is restored as a
    temporary guest without a network, started and removed again, and a notification
    is sent if that fails. They are off until you switch them on.
  * On a phone the search, the snapshots of a VM, the limits of a pool and long titles
    of dialogs are readable, and the open tab is in view. More texts are in Indonesian.
  * The ISO has nothing of the computer that made it in /sys any more.
  * A VM with the network mode "none" really has no network now, from its next start.
    One that hibernates, or has snapshots with RAM, keeps its hardware until then.
  * A template for notifications without a place for the title or the message no
    longer hides what happened.
  * A guest that was removed does not come back when the host loses its power a
    moment later.
  * Two backups of a guest in the same second no longer get the same name.
  * A backup or move of a large virtual disk is no longer given up after ten minutes
    while it still makes progress, all disks of a running VM are copied as of the
    same moment, and its file systems are only frozen for that moment.
  * A running VM moves between nodes with different versions of QEMU, if its machine
    type is known on both. If not, the message says which one is.
  * A container that is restored keeps having no limit for swap, if it had none.
  * For other programs: ports to guests of a private network, a ticket that
    opens a console once, and another password or SSH keys for a container.

  * Timely Cloud is gone: the servers of customers that a website made on this
    host, its token and its settings. A host that has customers or servers of a
    website is not updated and stays on 1.4.0, nothing is changed there. On all
    others the token is removed, and guests, networks and ports stay as they are.

 -- TimelyVE <hi@yardansh.com>  $(date -R)
EOF
gzip -9n "$STAGE/usr/share/doc/timelyve/changelog.Debian"
chmod 0755 "$STAGE"/DEBIAN/p*
find "$STAGE" -type d -exec chmod g-s {} + -exec chmod 0755 {} +
find "$STAGE" -type f ! -path '*/usr/bin/*' ! -path '*/DEBIAN/p*' ! -path '*/usr/lib/timelyve/*' ! -path '*/usr/sbin/*' ! -path '*/if-up.d/*' -exec chmod 0644 {} +
chmod 0755 "$STAGE/usr/sbin/timely-banner" "$STAGE/usr/sbin/timely-dhcp" "$STAGE/etc/network/if-up.d/timely-banner"

mkdir -p "$OUT_DIR"
DEB="$OUT_DIR/timelyve_${VERSION}_amd64.deb"
dpkg-deb --root-owner-group --build "$STAGE" "$DEB"
(cd "$OUT_DIR" && sha256sum "$(basename "$DEB")" >> SHA256SUMS.tmp && sort -u SHA256SUMS.tmp > SHA256SUMS && rm SHA256SUMS.tmp)
ls -lh "$DEB"
dpkg-deb --info "$DEB" | sed -n 1,20p
