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

  * Changes of the network of the host undo themselves. After "Apply" the panel asks
    whether everything still works; without an answer over the network in time (90
    seconds, or 30 seconds to 10 minutes) the configuration from before is back,
    also when the host was switched off or the panel stopped meanwhile. On the
    console: timely network keep, or undo. Programs that use the API get this with
    undo_after; without it a change stays at once, as before.
  * A report for finding problems, under Node > Summary or with "timely report" on a
    host whose panel does not open: versions, logs, storage, network, guests and
    tasks in one file, without passwords, keys and tokens. On request names and
    addresses become numbers. It is only downloaded.
  * New containers get their ID from 100 on and new VMs from 200 on, the lowest one
    that is free. Both can be changed under Datacenter > Options. Guests keep their
    IDs, and a range of your own counts for both kinds as before. The forms show the
    ID that a new guest gets, and containers are above VMs in the tree.
  * New containers of AlmaLinux 10, Rocky Linux 10, CentOS Stream 10, Fedora, Amazon
    Linux, openSUSE, Arch Linux, Devuan and Void Linux get SSH at their first start
    like the others.
  * Several containers of the same system at the same moment no longer break its image
    on the host. One that was broken like that before is fetched again.
  * A backup of a container right after it was turned off no longer fails with "can't
    read superblock".
  * What is chosen in a dropdown stays however the page is loaded again meanwhile, and
    the list stays open while other parts of the page move.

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
