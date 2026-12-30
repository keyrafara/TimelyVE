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

  * "Keep me signed in for 7 days" at the login. Every use of the panel makes it
    seven days again, for 90 days at most. Without it a login ends after 12
    hours, as before.
  * A restart of the host signs nobody out any more. After the update to this
    version everybody signs in once.
  * "Signed-in devices" in the menu of the user shows them and signs them out,
    one or all. Consoles that are open there end as well.
  * A new password signs out all other devices, and no longer the one it was
    changed on.
  * The terminal of the host, a new password and a new security key ask for the
    password again when the last login is more than 12 hours ago.
  * Menus and buttons show better what is under the pointer. The chosen entry
    of a list was black on black there.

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
