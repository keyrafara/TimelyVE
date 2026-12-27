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

  * Docker works in containers, also current versions. Docker on the host no
    longer takes the internet away from the guests.
  * Containers made from a template file or a backup start and get their
    network again on hosts with AppArmor. Existing containers go on running
    during the update, and get the new settings when they are next stopped
    and started.
  * New Alpine containers have SSH from the start. Existing ones do not get
    it by themselves.
  * New page Files: the folders behind shares and volumes, with search, a
    trash, previews, and uploads that go on after a lost connection.
  * SMB shares can be edited. Files belong to the user who makes them, and
    connections stay open when a share changes. A folder that is there
    already keeps its owners. If the list of shares says that its users
    cannot write to it, change that with Edit. root can no longer sign in to
    shares.
  * Timely Cloud: the page is gone. The website gets a token under Datacenter,
    Permissions, API Tokens, with the role Timely Cloud. The header
    "TimelyCloud=" no longer works. A key in use becomes the token
    root!timely-cloud, to be sent as TimelyAPIToken=root!timely-cloud=<key>.
  * A certificate ordered with ACME renews itself, and a failure is a
    notification.
  * The audit log no longer grows without end.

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
