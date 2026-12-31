#!/usr/bin/env bash
# Tests released files in a virtual machine of its own:
#
#   test-release.sh update debian-13|ubuntu-24.04 OLD.deb NEW.deb
#     an update with a running container and two running VMs (test-vm.py), a mail
#     from the panel, API tokens for one resource pool each (test-pool.py), then
#     a restart of the host. With
#     BROWSER, a Python that has Playwright, test-login.py signs in with Chrome
#     before and after it, and sees which logins last. That changes this
#     computer (names, nginx, a CA).
#   test-release.sh disks NEW.deb
#     RAID, ZFS, LVM, snapshots and ISOs on empty disks, by test-disks.sh
#   test-release.sh iso bios|uefi FILE.iso
#     an installation from the ISO on an empty disk, then a start from it
#
# WORK is the folder for its files. IMAGE and KEY take a disk image that is
# there already and the SSH key of its root, in place of a cloud image.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
WORK="${WORK:-build/test-release}"
SSH_PORT="${SSH_PORT:-2299}"
WEB_PORT="${WEB_PORT:-18099}"
POOL_PORT="${POOL_PORT:-18022}"
PASSWORD=rootpw12345
MACHINE=""
mkdir -p "$WORK"
WORK="$(cd "$WORK" && pwd)"

ok() { echo "ok    $*"; }
fail() { echo "FAIL  $*"; exit 1; }
check() { local what="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$what"; else fail "$what"; fi; }
# until_ok SECONDS WHAT COMMAND: tried until it works
until_ok() {
  local end=$((SECONDS + $1)) what="$2"; shift 2
  until "$@" >/dev/null 2>&1; do [ $SECONDS -lt $end ] || fail "$what"; sleep 3; done
  ok "$what"
}

ended() {
  [ -z "$MACHINE" ] || kill "$MACHINE" 2>/dev/null || true
}
trap ended EXIT

# machine ARGUMENTS: starts it in the background
machine() {
  # shellcheck disable=SC2054
  local accel=(-accel tcg,thread=multi -cpu Nehalem)
  [ -w /dev/kvm ] && accel=(-accel kvm -cpu host)
  qemu-system-x86_64 -M q35 "${accel[@]}" -smp 3 -m "${MEMORY:-3500}" \
    -netdev "user,id=n,hostfwd=tcp:127.0.0.1:$SSH_PORT-:22,hostfwd=tcp:127.0.0.1:$WEB_PORT-:8006,hostfwd=tcp:127.0.0.1:$POOL_PORT-:2022" \
    -device virtio-net-pci,netdev=n -device virtio-rng-pci -display none \
    -qmp "unix:$WORK/qmp,server,nowait" -serial "file:$WORK/serial.log" "$@" > "$WORK/qemu.log" 2>&1 &
  MACHINE=$!
}

SSH_OPTIONS=(-q -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5)
on() { timeout "${LIMIT:-60}" ssh "${SSH_OPTIONS[@]}" -i "$KEY" -p "$SSH_PORT" root@127.0.0.1 "$@"; }
copy() { scp "${SSH_OPTIONS[@]}" -i "$KEY" -P "$SSH_PORT" "$1" "root@127.0.0.1:$2"; }

# --- the update ---------------------------------------------------------------

# A cloud image, checked against the list of its publisher.
cloud_image() {
  local base file sums
  case "$1" in
    debian-13) base=https://cloud.debian.org/images/cloud/trixie/latest file=debian-13-genericcloud-amd64.qcow2 sums=SHA512SUMS ;;
    ubuntu-24.04) base=https://cloud-images.ubuntu.com/noble/current file=noble-server-cloudimg-amd64.img sums=SHA256SUMS ;;
    *) fail "unknown system: $1" ;;
  esac
  curl -fsSL --retry 3 -o "$WORK/$file" "$base/$file"
  curl -fsSL --retry 3 -o "$WORK/$sums" "$base/$sums"
  (cd "$WORK" && grep -E " [*]?$file\$" "$sums" | "$(tr '[:upper:]' '[:lower:]' <<< "${sums%S}")" -c -) || fail "checksum of $file"
  IMAGE="$WORK/$file"
  KEY="$WORK/key"
  [ -e "$KEY" ] || ssh-keygen -q -t ed25519 -N '' -f "$KEY"
  printf '#cloud-config\ndisable_root: false\nssh_authorized_keys:\n  - %s\nusers:\n  - name: root\n    ssh_authorized_keys:\n      - %s\n' "$(cat "$KEY.pub")" "$(cat "$KEY.pub")" > "$WORK/user-data"
  cloud-localds "$WORK/seed.img" "$WORK/user-data"
  SEED=(-drive "file=$WORK/seed.img,format=raw,if=virtio")
}

# A small system for the container, checked in the same way.
container_image() {
  local base=https://images.linuxcontainers.org path
  path="$(curl -fsSL --retry 3 "$base/meta/1.0/index-system" | grep '^alpine;3\.[0-9]*;amd64;default;' | sort -t';' -k2,2V | tail -1 | cut -d';' -f6)"
  curl -fsSL --retry 3 -o "$WORK/rootfs.tar.xz" "$base$path/rootfs.tar.xz"
  [ "$(curl -fsSL --retry 3 "$base${path}SHA256SUMS" | awk '$2 ~ /rootfs.tar.xz$/ {print $1}')" = "$(sha256sum "$WORK/rootfs.tar.xz" | cut -d' ' -f1)" ] || fail "checksum of the container image"
  xz -dc "$WORK/rootfs.tar.xz" | gzip -1 > "$WORK/container.tar.gz"
}

# In the machine: the panel, as its page uses it.
helpers() {
  cat <<END
P=https://127.0.0.1:8006/api/v1
login() { curl -sk -o /dev/null -w '%{http_code}' -c /root/cookie -H 'content-type: application/json' -d "{\"username\":\"root\",\"password\":\"\${1:-$PASSWORD}\"}" \$P/auth/login; }
api() { curl -sk --fail-with-body --max-time 500 -b /root/cookie -X "\$1" -H 'content-type: application/json' \${3:+-d "\$3"} "\$P\$2"; }
address() { lxc-info -n "\$1" -iH | grep -m1 '\\.'; }
inside() { a=\$(address "\$1"); [ -n "\$a" ] && ssh -q -i /root/ct -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 root@\$a cat /etc/hostname; }
make() { api POST "/containers" "{\"name\":\"\$1\",\"dist\":\"alpine\",\"release\":\"x\",\"local_template\":\"container.tar.gz\",\"disk_gb\":2,\"memory_mb\":256,\"cores\":1,\"net_mode\":\"nat\",\"onboot\":true,\"unprivileged\":true,\"password\":\"first pass:1\",\"ssh_key\":\"\$(cat /root/ct.pub)\"}" && { api POST "/containers/\$1/start" '{}' || lxc-info -n "\$1" -sH | grep -q RUNNING; }; }
END
}

# Names for the panel, a proxy in front of it, and a CA that Chrome trusts.
# Without a certificate it trusts, Chrome uses no security keys.
addresses() {
  local names name san="IP:127.0.0.1"
  names="$("$BROWSER" "$HERE/test-login.py" names)"
  for name in $names; do san="$san,DNS:$name"; done
  echo "127.0.0.1 $names" | sudo tee -a /etc/hosts >/dev/null
  openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=Test CA" -keyout "$WORK/ca.key" -out "$WORK/ca.pem" 2>/dev/null
  openssl req -newkey rsa:2048 -nodes -subj "/CN=panel" -keyout "$WORK/tls.key" -out "$WORK/tls.csr" 2>/dev/null
  openssl x509 -req -in "$WORK/tls.csr" -CA "$WORK/ca.pem" -CAkey "$WORK/ca.key" -CAcreateserial -days 30 \
    -extfile <(printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth\n' "$san") -out "$WORK/tls.pem" 2>/dev/null
  mkdir -p ~/.pki/nssdb
  certutil -d sql:"$HOME/.pki/nssdb" -N --empty-password 2>/dev/null || true
  certutil -d sql:"$HOME/.pki/nssdb" -A -t C,, -n timely-test -i "$WORK/ca.pem"
  sudo tee /etc/nginx/conf.d/timely-test.conf >/dev/null <<END
ssl_certificate $WORK/tls.pem;
ssl_certificate_key $WORK/tls.key;
server { listen 127.0.0.1:443 ssl; server_name public.timely.test; location / { proxy_pass https://127.0.0.1:$WEB_PORT; proxy_set_header Host \$host; } }
server { listen 127.0.0.1:443 ssl; server_name inner.timely.test; location / { proxy_pass https://127.0.0.1:$WEB_PORT; } }
END
  sudo rm -f /etc/nginx/sites-enabled/default
  sudo nginx -t -q || fail "the settings of nginx"
  sudo systemctl restart nginx || { sudo journalctl -u nginx --no-pager -n 15; sudo ss -tlnp; fail "nginx in front of the panel"; }
}

# SSH in a container of a pool, through its public port and from outside.
pool_port() { [[ "$(timeout 10 bash -c "head -c 4 < /dev/tcp/127.0.0.1/$POOL_PORT")" = SSH- ]]; }

signing_in() {
  WEB_PORT="$WEB_PORT" PASSWORD="$PASSWORD" "$BROWSER" "$HERE/test-login.py" "$1" "$WORK/login.json" || fail "signing in with Chrome: $1"
}

# As if every password had been entered a day ago.
long_ago() {
  on 'systemctl stop timely-daemon; python3 -' <<'END' && on 'systemctl start timely-daemon'
import json
file = "/etc/timely/sessions.json"
devices = json.load(open(file))
for device in devices: device["confirmed_at"] -= 86400
json.dump(devices, open(file, "w"))
END
}

# A mail server in the machine that notes what it gets, and the panel told to
# use it with a password as Gmail shows them, and worse.
mail_password='ab cd "ef\ gh'
mail_server() {
  on 'cat > /root/mails.py; setsid python3 /root/mails.py > /dev/null 2>&1 < /dev/null &' <<'END'
import base64, json, socketserver
class Mail(socketserver.StreamRequestHandler):
    def say(self, text): self.wfile.write(text.encode() + b"\r\n")
    def handle(self):
        login = ""
        self.say("220 test")
        while line := self.rfile.readline().decode().strip():
            if line.startswith("EHLO"): self.say("250-test\r\n250 AUTH PLAIN")
            elif line.startswith("AUTH PLAIN"):
                sent = line[10:].strip()
                if not sent: self.say("334 "); sent = self.rfile.readline().decode()
                login = base64.b64decode(sent).decode(); self.say("235 in")
            elif line == "DATA":
                self.say("354 go on"); mail = b""
                while (part := self.rfile.readline()) != b".\r\n": mail += part
                with open("/root/mails", "a") as f: f.write(json.dumps([login, mail.decode()]) + "\n")
                self.say("250 taken")
            else: self.say("250 ok")
socketserver.ThreadingTCPServer.allow_reuse_address = True
socketserver.ThreadingTCPServer(("127.0.0.1", 2525), Mail).serve_forever()
END
  MAIL_PASSWORD="$mail_password" python3 -c '
import json, os
print(json.dumps({"smtp_host": "127.0.0.1", "smtp_port": 2525, "smtp_user": "me@example.com", "smtp_pass": os.environ["MAIL_PASSWORD"], "smtp_to": "you@example.com"}))' > "$WORK/notify.json"
  copy "$WORK/notify.json" /root/notify.json
  check "mail is set up" on '. ./helpers; login >/dev/null; api PUT /notifications "$(cat notify.json)"'
  check "a mail is sent" on '. ./helpers; api POST /notifications/test "{\"target\":\"smtp\"}"'
  check "its password arrives whole ($(on 'curl --version' | cut -d' ' -f1,2 | head -1))" on 'python3 -c "
import json
mail = json.loads(open(\"/root/mails\").readline()); want = json.load(open(\"/root/notify.json\"))
assert mail[0] == \"\0me@example.com\0\" + want[\"smtp_pass\"], mail"'
}

# Up to 1.4.0 a host could work with a website, which made servers for its customers. Such a host
# is not updated; one without customers is, and keeps nothing of it.
website_on() {
  on 'cat > /root/website' <<'END'
token() { api POST /tokens "{\"token_name\":\"$1\",\"role\":\"$2\"}" | python3 -c 'import json, sys; print(json.load(sys.stdin)["data"]["token_header"])' > "/root/token-$1"; }
with() { curl -sk -o /dev/null -w '%{http_code}' -H "Authorization: $(cat "/root/token-$1")" "$P$2"; }
site() { curl -sk --fail-with-body --max-time 300 -X "$1" -H "Authorization: $(cat /root/token-site)" -H 'content-type: application/json' ${3:+-d "$3"} "$P/cloud$2"; }
server() { site GET /customers/ann | python3 -c 'import json, sys; print(json.load(sys.stdin)["data"]["servers"][0]["'"$1"'"])'; }
settled() { [ -e "$(ls -d /var/lib/lxc/*web* | head -1)/config" ] && [ "$(server status)" = running ]; }
state() { dpkg-query -W -f '${Version} ${Status}\n' timelyve; sha256sum /etc/timely/cloud.json /etc/timely/tokens.json /usr/bin/timely-daemon /var/lib/lxc/*/config; systemctl show -P MainPID timely-daemon; for c in $(ls /var/lib/lxc); do lxc-info -n "$c" -pH; done; }
END
  check "a host works with a website" on '. ./helpers; . ./website; login >/dev/null; token site TimelyCloud; token other PVEAuditor
    api PUT /cloud "{\"storage\":\"local\",\"images\":[\"container.tar.gz\"],\"total\":{\"servers\":5,\"cores\":2,\"memory_mb\":1024,\"disk_gb\":10}}" &&
    site POST /customers "{\"id\":\"ann\",\"name\":\"Ann\",\"limits\":{\"servers\":1,\"cores\":1,\"memory_mb\":256,\"disk_gb\":2}}" &&
    site POST /customers/ann/servers "{\"label\":\"web\",\"image\":\"container.tar.gz\",\"cores\":1,\"memory_mb\":128,\"disk_gb\":1,\"password\":\"first pass:1\"}"'
  until_ok 200 "a customer has a server" on '. ./helpers; . ./website; settled'
  on '. ./website; state' > "$WORK/state"
  if LIMIT=300 on 'DEBIAN_FRONTEND=noninteractive apt-get -qq -y install /root/new.deb' > "$WORK/refused.log" 2>&1; then fail "a host with customers is not updated"; fi
  check "a host with customers is not updated" grep -q "Stay on 1.4.0. Nothing was changed" "$WORK/refused.log"
  on '. ./website; state' > "$WORK/state.after"
  check "and nothing of it was changed or stopped" cmp "$WORK/state" "$WORK/state.after"
  check "its website goes on working" on '. ./website; . ./helpers; settled'
  LIMIT=120 on '. ./helpers; . ./website; id="$(server id)"; site POST "/customers/ann/servers/$id/kill"; site DELETE "/customers/ann/servers/$id" && site DELETE /customers/ann' > "$WORK/customer.log" 2>&1 || { cat "$WORK/customer.log"; fail "a customer is removed"; }
}

website_off() {
  check "the token of the website is gone" on '. ./helpers; . ./website; ! grep -q "root!site\|TimelyCloud" /etc/timely/tokens.json && [ "$(with site /containers)" = 401 ] && journalctl -u timely-daemon | grep -q "API token removed.*root!site"'
  check "and the other one works" on '. ./helpers; . ./website; [ "$(with other /containers)" = 200 ]'
  check "nothing is left of its settings and networks" on '. ./helpers; . ./website; [ ! -e /etc/timely/cloud.json ] && ! nft list tables | grep timely_cloud && ! ip link | grep tcloud && ! pgrep -f "[t]imely-cloud" && [ "$(with other /cloud/info)" = 404 ]'
}

update() {
  local system="$1" old="$2" new="$3" from to pid
  from="$(dpkg-deb -f "$old" Version)" to="$(dpkg-deb -f "$new" Version)"
  echo "$system: $from to $to, sha256 $(sha256sum "$new" | cut -d' ' -f1)"
  SEED=()
  [ -n "${IMAGE:-}" ] || cloud_image "$system"
  container_image
  rm -f "$WORK/disk.qcow2"
  qemu-img create -q -f qcow2 -b "$(realpath "$IMAGE")" -F "$(qemu-img info "$IMAGE" | awk '/^file format:/ {print $3}')" "$WORK/disk.qcow2" 20G
  # shellcheck disable=SC2086
  machine -drive "file=$WORK/disk.qcow2,if=virtio,cache=unsafe" "${SEED[@]}" ${BOOT:-}
  until_ok 400 "the machine is up" on true
  LIMIT=400 on 'command -v cloud-init >/dev/null && cloud-init status --wait >/dev/null; mkdir -p /var/lib/timely/template/cache; ssh-keygen -q -t ed25519 -N "" -f /root/ct </dev/null'  || true
  helpers > "$WORK/helpers"
  copy "$WORK/helpers" /root/helpers
  copy "$old" /root/old.deb
  copy "$new" /root/new.deb
  copy "$WORK/container.tar.gz" /var/lib/timely/template/cache/

  LIMIT=1500 on "export DEBIAN_FRONTEND=noninteractive; { [ -n '${IMAGE_READY:-}' ] || apt-get -qq update; } && apt-get -qq -y install /root/old.deb" > "$WORK/install.log" 2>&1 || fail "installation of $from"
  ok "installation of $from"
  if [ -n "${BROWSER:-}" ]; then
    addresses
    copy "$WORK/tls.pem" /etc/timely/tls/cert.pem
    copy "$WORK/tls.key" /etc/timely/tls/key.pem
  fi
  on "printf 'user=root\npass=$PASSWORD\n' > /etc/timely/admin.conf; systemctl restart timely-daemon timely-proxy"
  until_ok 120 "login" on '. ./helpers; [ "$(login)" = 200 ]'
  [ -z "${BROWSER:-}" ] || signing_in before
  LIMIT=600 on '. ./helpers; make before' > "$WORK/container.log" 2>&1 || { cat "$WORK/container.log"; fail "a container"; }
  ok "a container runs"
  # Versions up to 1.1.1 do not set up SSH in Alpine, so it is tested in the new one.
  until_ok 120 "the container has an address" on '. ./helpers; [ -n "$(address before)" ]'
  # Somebody outside with a mail server, to see that nothing limits this guest.
  LIMIT=60 on 'cat > /root/outside; bash /root/outside' <<'END'
ip netns add outside; ip link add out0 type veth peer name in0 netns outside
ip addr add 10.99.0.1/24 dev out0; ip link set out0 up
ip -n outside addr add 10.99.0.2/24 dev in0; ip -n outside addr add 9.9.9.9/32 dev lo; ip route add 9.9.9.9 via 10.99.0.2 table 99; ip rule add to 9.9.9.9 table 99
ip -n outside link set in0 up; ip -n outside link set lo up; ip -n outside route add default via 10.99.0.1
echo 'import socketserver as s; s.ThreadingTCPServer(("", 25), s.BaseRequestHandler).serve_forever()' > /root/mail.py
ip netns exec outside setsid python3 /root/mail.py > /dev/null 2>&1 < /dev/null &
END
  local mail='nsenter -t "$(lxc-info -n before -pH)" -n python3 -c "import socket; socket.create_connection((\"10.99.0.2\", 25), 5)"'
  until_ok 30 "a guest made by hand reaches port 25" on "$mail"
  pid="$(on 'lxc-info -n before -pH')"
  copy "$HERE/test-vm.py" /root/test-vm.py
  LIMIT=600 on "python3 -I /root/test-vm.py before '$PASSWORD'" || fail "the VMs of $from"

  if dpkg --compare-versions "$from" lt 1.5.0; then website_on; fi
  # A watchdog that the panel resets, and that nobody may forget in the update.
  local boot updated
  on '. ./helpers; login >/dev/null; api PUT /ha/watchdog "{\"softdog_enabled\":true}"' > /dev/null || fail "the watchdog is switched on"
  until_ok 60 "the watchdog of the host runs" on 'grep -q "^active" /sys/class/watchdog/watchdog0/state'
  boot="$(on 'cat /proc/sys/kernel/random/boot_id')"
  LIMIT=900 on 'DEBIAN_FRONTEND=noninteractive apt-get -qq -y install /root/new.deb' > "$WORK/update.log" 2>&1 || { tail -20 "$WORK/update.log"; fail "update to $to"; }
  ok "update to $to"
  updated=$SECONDS
  check "the package is $to" on "[ \"\$(dpkg-query -W -f '\${Version} \${Status}' timelyve)\" = '$to install ok installed' ]"
  until_ok 120 "login after the update" on '. ./helpers; [ "$(login)" = 200 ]'
  check "the panel says $to" on ". ./helpers; api GET /version | grep -qF '$to'"
  check "a wrong password is refused" on '. ./helpers; [ "$(login wrong)" != 200 ]; login >/dev/null'
  [ -z "${BROWSER:-}" ] || signing_in after
  mail_server
  if [ -n "${BROWSER:-}" ]; then
    signing_in new
    check "the mail says so" on 'grep -q "Subject: .*Sign-in with a new device.*Safari on iPhone" /root/mails'
    check "only root reads the browsers" on '[ "$(stat -c "%a %U" /etc/timely/browsers.json)" = "600 root" ]'
  fi
  check "all services run" on 'systemctl is-active timely-daemon timely-proxy timely-guests timely-ha timely-statd'
  if dpkg --compare-versions "$from" lt 1.5.0; then website_off; fi
  check "the container was not interrupted" on "[ \"\$(lxc-info -n before -pH)\" = '$pid' ]"
  check "and still reaches port 25" on "$mail"
  LIMIT=600 on "python3 -I /root/test-vm.py after '$PASSWORD'" || fail "the VMs of $from in $to"
  on 'nft flush ruleset'
  until_ok 60 "and gets its internet back when all firewall rules were taken away" on "$mail"
  LIMIT=600 on '. ./helpers; login >/dev/null; make after' > "$WORK/container.log" 2>&1 || { cat "$WORK/container.log"; fail "a new container"; }
  ok "a new container runs"
  if [ -z "${NO_SSH:-}" ]; then until_ok 600 "SSH in the new container" on '. ./helpers; [ "$(inside after)" = after ]'; fi

  copy "$HERE/test-pool.py" /root/test-pool.py
  LIMIT=2400 on "NO_SSH=${NO_SSH:-} python3 -I /root/test-pool.py container.tar.gz '$PASSWORD' 9.9.9.9 10.99.0.2 2022" || fail "tokens for one pool"
  until_ok 60 "the port of a pool is open to the outside" pool_port

  if [ -n "${BROWSER:-}" ]; then
    signing_in stay
    check "only root reads the devices that are signed in" on '[ "$(stat -c "%a %U" /etc/timely/sessions.json)" = "600 root" ]'
  fi
  [ $((SECONDS - updated)) -gt 150 ] || sleep $((151 - SECONDS + updated))
  check "the watchdog did not restart the host after the update" on "[ \"\$(cat /proc/sys/kernel/random/boot_id)\" = '$boot' ] && grep -q '^inactive' /sys/class/watchdog/watchdog0/state"
  LIMIT=600 on '. ./helpers; login >/dev/null; make gone && api POST "/containers/gone/destroy?force=1" "{}"' > "$WORK/container.log" 2>&1 || { cat "$WORK/container.log"; fail "a container is removed"; }
  on 'touch /run/before-restart; (sleep 1; systemctl reboot) >/dev/null 2>&1 &'
  sleep 5
  until_ok 400 "the host is back" on '[ ! -e /run/before-restart ]'
  until_ok 240 "both containers started with the host" on 'for c in before after; do lxc-info -n $c -sH | grep -q RUNNING || exit 1; done'
  check "and one that was removed did not" on '[ ! -e /var/lib/lxc/gone ] && ! ls /var/lib/timely/images | grep gone'
  if [ -z "${NO_SSH:-}" ]; then until_ok 600 "SSH in the new container after the restart" on '. ./helpers; [ "$(inside after)" = after ]'; until_ok 600 "and through the port of the pool" pool_port; fi
  until_ok 120 "login after the restart" on '. ./helpers; [ "$(login)" = 200 ]'
  if [ -n "${BROWSER:-}" ]; then
    signing_in stayed
    long_ago
    until_ok 60 "the panel is back" on '. ./helpers; api GET /health'
    signing_in asked
  fi
}

# --- disks --------------------------------------------------------------------

disks() {
  local new="$1" i extra=()
  echo "disks: $(dpkg-deb -f "$new" Version), sha256 $(sha256sum "$new" | cut -d' ' -f1)"
  SEED=()
  [ -n "${IMAGE:-}" ] || cloud_image ubuntu-24.04
  rm -f "$WORK/disk.qcow2"
  qemu-img create -q -f qcow2 -b "$(realpath "$IMAGE")" -F "$(qemu-img info "$IMAGE" | awk '/^file format:/ {print $3}')" "$WORK/disk.qcow2" 20G
  for i in $(seq 10); do
    rm -f "$WORK/t$i.img"; truncate -s 2G "$WORK/t$i.img"
    extra+=(-drive "file=$WORK/t$i.img,format=raw,if=none,id=t$i,cache=unsafe" -device "virtio-blk-pci,drive=t$i,serial=t$i")
  done
  # Named as the first one, or the BIOS tries an empty disk and gives up.
  machine -drive "file=$WORK/disk.qcow2,if=none,id=system,cache=unsafe" -device virtio-blk-pci,drive=system,bootindex=0 "${SEED[@]}" "${extra[@]}"
  until_ok 400 "the machine is up" on true
  LIMIT=400 on 'command -v cloud-init >/dev/null && cloud-init status --wait >/dev/null' || true
  helpers > "$WORK/helpers"
  copy "$WORK/helpers" /root/helpers
  copy "$HERE/test-disks.sh" /root/test-disks.sh
  copy "$new" /root/new.deb
  LIMIT=1500 on 'export DEBIAN_FRONTEND=noninteractive; apt-get -qq update && apt-get -qq -y install /root/new.deb lvm2 zfsutils-linux' > "$WORK/install.log" 2>&1 || { tail -20 "$WORK/install.log"; fail "installation"; }
  ok "installation"
  on "printf 'user=root\npass=$PASSWORD\n' > /etc/timely/admin.conf; systemctl restart timely-daemon timely-proxy"
  until_ok 120 "login" on '. ./helpers; [ "$(login)" = 200 ]'
  LIMIT=1500 on 'bash /root/test-disks.sh' || fail "disks"
}

# --- the ISO --------------------------------------------------------------------

# screen FILE | key NAME...: over QMP
control() {
  python3 - "$WORK/qmp" "$@" <<'END'
import json, socket, sys, time
s = socket.socket(socket.AF_UNIX); s.settimeout(30); s.connect(sys.argv[1]); f = s.makefile("rw"); f.readline()
def run(name, **args):
    f.write(json.dumps({"execute": name, "arguments": args}) + "\n"); f.flush()
    while True:
        answer = json.loads(f.readline())
        if "error" in answer: sys.exit(answer["error"]["desc"])
        if "return" in answer: return
run("qmp_capabilities")
if sys.argv[2] == "screen": run("screendump", filename=sys.argv[3])
for key in sys.argv[3:] if sys.argv[2] == "key" else []:
    run("send-key", keys=[{"type": "qcode", "data": key}]); time.sleep(0.25)
END
}

typed() { sed 's/./& /g' <<< "$PASSWORD"; }

answers() { curl -sk --max-time 5 "https://127.0.0.1:$WEB_PORT/api/v1/health" | grep -q version; }

# The same picture for a while: the installer waits for an answer. The menu
# before it shows for a few seconds only.
installer_waits() {
  local last="" same=0 now
  for _ in $(seq 200); do
    sleep 3
    control screen "$WORK/screen.ppm" || continue
    now="$(sha256sum < "$WORK/screen.ppm")"
    if [ "$now" = "$last" ] && [ "$(sed -n 2p "$WORK/screen.ppm" | head -c 20 | tr -d '\0')" = "1280 800" ]; then same=$((same + 1)); else same=0; fi
    last="$now"
    [ $same -lt 6 ] || return 0
  done
  return 1
}

iso() {
  local firmware="$1" file="$2" flash=() version
  version="$(basename "$file" | sed -E 's/^timelyve-(.*)-amd64\.iso$/\1/')"
  echo "ISO $version, $firmware, sha256 $(sha256sum "$file" | cut -d' ' -f1)"
  if [ "$firmware" = uefi ]; then
    local ovmf="${OVMF:-/usr/share/OVMF}"
    cp "$ovmf/OVMF_VARS_4M.fd" "$WORK/vars.fd"
    flash=(-drive "if=pflash,format=raw,readonly=on,file=$ovmf/OVMF_CODE_4M.fd" -drive "if=pflash,format=raw,file=$WORK/vars.fd")
  fi
  rm -f "$WORK/disk.qcow2"
  qemu-img create -q -f qcow2 "$WORK/disk.qcow2" 16G
  # The disk first: it is empty until the installation is over.
  machine "${flash[@]}" -vga std -drive "file=$WORK/disk.qcow2,if=none,id=disk,cache=unsafe" -device virtio-blk-pci,drive=disk,bootindex=1 \
    -drive "file=$file,if=none,id=cd,media=cdrom,readonly=on" -device ide-cd,drive=cd,bootindex=2
  installer_waits || fail "the installer starts"
  ok "the installer starts"
  # Disk, network, password twice, summary.
  control key ret; sleep 2
  control key ret; sleep 2
  # shellcheck disable=SC2046
  control key $(typed) tab $(typed) ret; sleep 2
  control key ret
  # At its end it waits for Enter to restart.
  local end=$((SECONDS + ${INSTALL_LIMIT:-1200}))
  until answers; do
    [ $SECONDS -lt $end ] || { control screen "$WORK/screen.ppm"; fail "installation and start from the disk"; }
    sleep 10
    control key ret || true
  done
  ok "installation and start from the disk"
  check "the panel says $version" sh -c "curl -sk https://127.0.0.1:$WEB_PORT/api/v1/health | grep -qF '\"$version\"'"
  login() { [ "$(curl -sk -o /dev/null -w '%{http_code}' -H 'content-type: application/json' -d "{\"username\":\"root\",\"password\":\"$1\"}" "https://127.0.0.1:$WEB_PORT/api/v1/auth/login")" = 200 ]; }
  check "login with the password of the installation" login "$PASSWORD"
  if login wrong; then fail "a wrong password is refused"; else ok "a wrong password is refused"; fi
  printf '#!/bin/sh\necho %s\n' "$PASSWORD" > "$WORK/ask"; chmod 700 "$WORK/ask"
  shell() { SSH_ASKPASS="$WORK/ask" SSH_ASKPASS_REQUIRE=force timeout 60 ssh "${SSH_OPTIONS[@]}" -o PubkeyAuthentication=no -p "$SSH_PORT" root@127.0.0.1 "$@" < /dev/null; }
  until_ok 120 "SSH with the password of the installation" shell true
  check "all services run" shell 'systemctl is-active timely-daemon timely-proxy timely-guests'
  check "no service failed" shell '[ -z "$(systemctl --failed --no-legend)" ]'
}

case "${1:-}" in
  update) [ $# -eq 4 ] || fail "update SYSTEM OLD.deb NEW.deb"; update "$2" "$3" "$4" ;;
  disks) [ $# -eq 2 ] || fail "disks NEW.deb"; disks "$2" ;;
  iso) [ $# -eq 3 ] || fail "iso bios|uefi FILE.iso"; iso "$2" "$3" ;;
  *) sed -n '2,16p' "$0"; exit 1 ;;
esac
echo "Everything passed"
