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

  * Guests in private networks, behind NAT, on vmbr1 and in simple networks of
    the SDN have an address, names and the internet on hosts whose own firewall
    refuses what it does not know, as the images of Oracle Cloud do. The panel lets
    through what these guests need, right before the refusal and in no file. What
    guests in private networks may reach stays the same.
  * Public ports of guests work on such hosts, and come back by themselves when the
    firewall of the host is loaded again.
  * With Docker on the host, guests in private networks have the internet also when
    there is no other network for guests.
  * The page of a container says when it has no address.
  * What is chosen in a form of the panel stays when the page is drawn again, and
    a form is empty after it was saved. The keyboard works in dropdowns.
  * When the package is removed, its rules leave the firewall of the host.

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
