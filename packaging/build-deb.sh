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

  * New containers get SSH even when the network comes late, another apt is at
    work, or their setup is interrupted.
  * Guests behind NAT get their internet and their ports back by themselves when
    all firewall rules of the host were taken away, for example by a restart of
    nftables. So does the firewall of the panel.
  * Containers without a network start. A container whose making was interrupted
    leaves no disk behind when it is removed.
  * Whether a running container starts with the host is shown as it is set now.
  * Timely Cloud: a server or a bigger disk that does not fit on the storage is
    refused, also for requests at the same moment. A nightly backup that does
    not fit is skipped and reported. The website can suspend one server.
  * Timely Cloud: servers that the website made cannot reach port 25 of others
    any more, also those that are there already. Ports 465 and 587 are open. An
    administrator can allow port 25 for one server, under Network.
  * Timely Cloud: one server cannot use up the connections of the host. The
    limit can be changed in the settings of Timely Cloud.
  * Timely Cloud: servers with little memory no longer lose a program when they
    write a lot, the ports and limits of a server follow when an administrator
    gives it another address, and what is suspended while it is being made or
    installed stays off.
  * Guests made in the panel are not changed by any of these limits.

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
