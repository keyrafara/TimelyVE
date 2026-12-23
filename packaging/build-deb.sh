#!/usr/bin/env bash
# Build the TimelyVE .deb. Up to 1.0.10 the package was called timely-cloud.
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

  * TimelyVE release.
  * The product and the package are called TimelyVE and timelyve. Installing
    this package replaces timely-cloud; guests, data and settings stay.
  * Console: the terminal fills its view, full-screen programs work and are
    still there after opening it again, special characters arrive intact.
  * Hosts without a hwaddress line for vmbr0 no longer lose their gateway
    shortly after boot.
  * The migration from the names used up to 1.0.5 is removed. Servers with
    1.0.5 or older have to install 1.0.6 first; this version refuses them.
  * Container backups made before the upgrade to 1.0.6 are refused; only
    1.0.6 can restore them.
  * Restarting the HA service no longer ends VMs it started.
  * WebAuthn/FIDO2 + two-step TFA login, SPICE ticket proxy, ESXi import,
    PBS jobs, CA pinning, LDAP/AD sync, PVE9 API batch 12.
  * TimelyVE UI/brand, verified scheduled backups, node-power
    type-name confirmation, guest IP/CGNAT rows, first-boot SSH on CT.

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
dpkg-deb --info "$DEB" | head -20
