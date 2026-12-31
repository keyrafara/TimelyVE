#!/usr/bin/env bash
# Runs in the machine of `test-release.sh disks`, with the panel installed and
# ten empty disks. Goes through the API, as the page of the panel does.
set -uo pipefail
. /root/helpers

ok() { echo "ok    $*"; }
fail() { echo "FAIL  $*"; exit 1; }
check() { local what="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$what"; else fail "$what"; fi; }
# The panel calls disks by their real names.
d() { readlink -f "/dev/disk/by-id/virtio-t$1"; }
names() { local out="" i; for i in "$@"; do out="$out,\"$(d "$i")\""; done; echo "[${out#,}]"; }
first() { lsblk -nrpo NAME "$1" | sed -n 2p; }
# What is on disks, at both ends, where all signatures are.
content() { local i; for i in "$@"; do head -c 8M "$(d "$i")"; tail -c 8M "$(d "$i")"; done | sha256sum; }
does() { local what="$1" out; shift; out="$(api "$@" 2>&1)" || fail "$what: $out"; ok "$what"; }
# refuses WHAT PATTERN METHOD PATH BODY
refuses() {
  local what="$1" pattern="$2" out; shift 2
  if out="$(api "$@")"; then fail "$what was done: $out"; fi
  grep -qE "$pattern" <<< "$out" || fail "$what: another message: $out"
}
clean() {
  local i p
  for i in "$@"; do
    for p in $(lsblk -nrpo NAME "$(d "$i")" | tac); do wipefs -qaf "$p"; done
    dd if=/dev/zero of="$(d "$i")" bs=1M count=8 status=none
    dd if=/dev/zero of="$(d "$i")" bs=1M seek=$(($(blockdev --getsize64 "$(d "$i")") / 1048576 - 8)) count=8 status=none
    blockdev --rereadpt "$(d "$i")"
  done
  udevadm settle
}
# Every way to write on a whole disk. Disk 10 is always a free one.
in_use() {
  local what="$1" n="$2" pattern="$3" dev before
  dev="$(d "$n")" before="$(content "$n" 10)"
  refuses "$what: wipe" "$pattern" POST /disks/wipe "{\"device\":\"$dev\"}"
  refuses "$what: new partition table" "$pattern" POST /disks/init-gpt "{\"device\":\"$dev\"}"
  refuses "$what: format" "$pattern" POST /disks/format "{\"device\":\"$dev\",\"fstype\":\"ext4\"}"
  refuses "$what: mdadm" "$pattern" POST /raid/create "{\"name\":\"no\",\"engine\":\"mdadm\",\"level\":\"raid1\",\"devices\":$(names 10 "$n")}"
  refuses "$what: btrfs" "$pattern" POST /raid/create "{\"name\":\"no\",\"engine\":\"btrfs\",\"level\":\"raid1\",\"devices\":$(names 10 "$n")}"
  refuses "$what: ZFS" "$pattern" POST /raid/create "{\"name\":\"no\",\"engine\":\"zfs\",\"level\":\"mirror\",\"devices\":$(names 10 "$n")}"
  refuses "$what: ZFS storage" "$pattern" POST /storage/zfs "{\"name\":\"no\",\"raid_level\":\"mirror\",\"devices\":$(names 10 "$n")}"
  refuses "$what: LVM-Thin" "$pattern" POST /storage/lvmthin "{\"name\":\"no\",\"device\":\"$dev\"}"
  [ "$(content "$n" 10)" = "$before" ] || fail "$what: the disks were changed"
  ok "$what: refused in all eight ways, nothing was written"
}

[ "$(login)" = 200 ] || fail "login"
for m in zfs raid1 raid456 dm-thin-pool btrfs; do modprobe "$m" || fail "module $m"; done

# --- disks in use -------------------------------------------------------------

pvcreate -qq "$(d 1)" && vgcreate -qq used "$(d 1)" && lvcreate -qq -L 100M -n data used || fail "LVM on a disk"
in_use "a disk with LVM" 1 "LVM2_member|in use by"
vgchange -qq -an used
in_use "a disk with LVM that is switched off" 1 "LVM2_member"

echo ',,L' | sfdisk -q "$(d 2)"; udevadm settle
pvcreate -qq "$(first "$(d 2)")" && vgcreate -qq part "$(first "$(d 2)")" && lvcreate -qq -L 100M -n data part || fail "LVM on a partition"
in_use "a disk with LVM on a partition" 2 "LVM2_member|in use by"

# Without a signature on the disk, only the kernel knows.
dmsetup create plain --table "0 100000 linear $(d 3) 2048"
in_use "a disk under a device mapper volume" 3 "in use by dm-"
echo ',,L' | sfdisk -q "$(d 4)"; udevadm settle
dmsetup create plainpart --table "0 100000 linear $(first "$(d 4)") 2048"
in_use "a partition under a device mapper volume" 4 "in use by dm-"
refuses "the same disk by another name" "in use by dm-" POST /disks/wipe '{"device":"/dev/disk/by-id/virtio-t3"}'
ok "the same disk by another name is refused"

vgchange -qq -ay used; vgremove -qq -f used part; pvremove -qq "$(d 1)" "$(first "$(d 2)")"; dmsetup remove plain; dmsetup remove plainpart; udevadm settle
does "a disk that LVM left is wiped" POST /disks/wipe "{\"device\":\"$(d 1)\"}"
does "a disk that LVM left is formatted" POST /disks/format "{\"device\":\"$(d 2)\",\"fstype\":\"ext4\"}"
does "a disk that the volume left gets a partition table" POST /disks/init-gpt "{\"device\":\"$(d 3)\"}"
does "and is formatted" POST /disks/format "{\"device\":\"$(d 3)\",\"fstype\":\"xfs\"}"
clean 1 2 3 4

# --- levels ---------------------------------------------------------------------

free="$(content 1 2 3 4)"
for try in mdadm:mirror mdadm:raid7 btrfs:raid5 btrfs:mirror zfs:raid0 zfs:raid10 zfs:raidz9 zfs: lvm:raid1; do
  refuses "${try%%:*} with the level '${try#*:}'" "must be" POST /raid/create "{\"name\":\"no\",\"engine\":\"${try%%:*}\",\"level\":\"${try#*:}\",\"devices\":$(names 1 2 3 4)}"
done
for level in raid1 raid5 nonsense; do
  refuses "a ZFS storage with the level '$level'" "must be" POST /storage/zfs "{\"name\":\"no\",\"raid_level\":\"$level\",\"devices\":$(names 1 2 3 4)}"
done
[ "$(content 1 2 3 4)" = "$free" ] || fail "a refused level changed the disks"
ok "levels that an engine does not have are refused, nothing was written"

does "mdadm RAID 5" POST /raid/create "{\"name\":\"five\",\"engine\":\"mdadm\",\"level\":\"raid5\",\"devices\":$(names 1 2 3)}"
check "it is RAID 5 with three disks" sh -c 'mdadm --detail /dev/md/five | grep -q "Raid Level : raid5" && mdadm --detail /dev/md/five | grep -q "Raid Devices : 3"'
mdadm --wait /dev/md/five >/dev/null 2>&1; sleep 2
in_use "a disk of a RAID" 1 "linux_raid_member|in use by"
does "the RAID itself is formatted" POST /disks/format '{"device":"/dev/md/five","fstype":"ext4"}'
dmsetup create onraid --table "0 100000 linear $(readlink -f /dev/md/five) 2048"
refuses "a RAID in use" "in use by dm-" POST /disks/format '{"device":"/dev/md/five","fstype":"ext4"}'
ok "a RAID that something is built on is not formatted"
dmsetup remove onraid; mdadm -q --stop /dev/md/five; mdadm -q --zero-superblock "$(d 1)" "$(d 2)" "$(d 3)"
clean 1 2 3

does "Btrfs RAID 1" POST /raid/create "{\"name\":\"bone\",\"engine\":\"btrfs\",\"level\":\"raid1\",\"devices\":$(names 1 2)}"
mount "$(d 1)" /mnt
check "it is RAID 1" sh -c 'btrfs filesystem df /mnt | grep -q "^Data, RAID1:"'
umount /mnt; clean 1 2

# level as the form sends it: what ZFS has to make of it
for try in raid1:mirror-0:2 mirror:mirror-0:2 raid5:raidz1-0:3 raidz:raidz1-0:3 raid6:raidz2-0:4; do
  IFS=: read -r level vdev count <<< "$try"
  # shellcheck disable=SC2046
  does "ZFS with the level '$level'" POST /raid/create "{\"name\":\"zed\",\"engine\":\"zfs\",\"level\":\"$level\",\"devices\":$(names $(seq "$count"))}"
  check "it is $vdev" sh -c "zpool status zed | grep -q '^\s*$vdev '"
  zpool destroy zed || fail "zpool destroy"
  # shellcheck disable=SC2046
  clean $(seq "$count")
done

does "a ZFS storage with RAIDZ1" POST /storage/zfs "{\"name\":\"zpart\",\"raid_level\":\"raidz\",\"add_storage\":false,\"devices\":$(names 1 2 3)}"
check "it is raidz1" sh -c "zpool status zpart | grep -q 'raidz1-0'"
in_use "a disk of a ZFS pool" 1 "zfs_member"
does "a ZFS storage with one disk" POST /storage/zfs "{\"name\":\"zone\",\"raid_level\":\"single\",\"add_storage\":false,\"devices\":$(names 4)}"

# --- snapshots --------------------------------------------------------------------

snaps() { api GET "/vms/$1/snapshots" | python3 -c 'import json,sys; print(" ".join(s["tag"] for s in json.load(sys.stdin)["data"]))'; }
vm_on() {
  api POST /vms "{\"name\":\"on-$1\",\"cores\":1,\"memory_mb\":256,\"disk_gb\":1,\"storage\":\"$1\"}" > /root/vm.json || fail "a VM on $1: $(cat /root/vm.json)"
  VM="$(python3 -c 'import json; d=json.load(open("/root/vm.json"))["data"]; print(d.get("id") or d["config"]["id"])')"
  ok "a VM on $1"
}
has() { [ "$(snaps "$VM")" = "$1" ] || fail "$2: the list says '$(snaps "$VM")'"; ok "$2"; }

volume_of() { python3 -c 'import json,sys; print(json.load(open(f"/var/lib/timely/vms/{sys.argv[1]}.json"))["volume_uri"])' "$1"; }
sum_of() { blockdev --flushbufs "$(volume_of "$1")"; sha256sum < "$(volume_of "$1")"; }
newest() { ls -t /var/lib/timely/backups/timely-backup-vm-"$VM"-*.vminc 2>/dev/null | head -1 | xargs -r basename; }
# The disk of a VM that is off, twice, and back into volumes of the same storage.
incremental_on() {
  local st="$1" at name="" old i
  local -a names sums
  for at in 100 700; do
    dd if=/dev/urandom of="$(volume_of "$VM")" bs=1M seek="$at" count=40 conv=notrunc,fsync status=none || fail "dd"
    old="$(newest)"
    api POST "/vms/$VM/backup?incremental=1" > /root/bak.json || fail "an incremental backup on $st: $(cat /root/bak.json)"
    for i in $(seq 240); do name="$(newest)"; [ -n "$name" ] && [ "$name" != "$old" ] && [ -e "/var/lib/timely/backups/$name.verify.json" ] && break; sleep 0.5; done
    [ -n "$name" ] && [ "$name" != "$old" ] || fail "an incremental backup on $st did not come"
    names+=("$name"); sums+=("$(sum_of "$VM")")
    sleep 1
  done
  [ "${sums[0]}" != "${sums[1]}" ] || fail "nothing was written to $st"
  local second="/var/lib/timely/backups/.incremental/${names[1]%.vminc}.pack"
  [ "$(stat -c %s "$second")" -lt 50000000 ] || fail "the second backup on $st stored everything"
  for i in 0 1; do
    api POST "/backups/${names[$i]}/restore" "{\"target_id\":80$i,\"target_storage\":\"$st\"}" > /root/bak.json || fail "a restore on $st: $(cat /root/bak.json)"
    [ -b "$(volume_of 80$i)" ] || fail "VM 80$i has no volume on $st: $(ls -lL "$(volume_of 80$i)" 2>&1)"
    [ "$(sum_of 80$i)" = "${sums[$i]}" ] || fail "the disk of VM 80$i on $st is another one"
    api DELETE "/vms/80$i?confirm=80$i" > /dev/null || fail "VM 80$i cannot be removed"
  done
  for name in "${names[@]}"; do api DELETE "/backups/$name" > /dev/null || fail "a backup cannot be removed"; done
  ok "two incremental backups of a volume on $st, restored to the same bytes"
}

does "a ZFS storage with a mirror" POST /storage/zfs "{\"name\":\"tank\",\"raid_level\":\"mirror\",\"devices\":$(names 5 6)}"
vm_on tank
does "a snapshot on ZFS" POST "/vms/$VM/snapshots" '{"name":"one","include_ram":false}'
snap="$(zfs list -Hrt snapshot -o name tank)"
zfs hold keep "$snap" || fail "zfs hold"
refuses "a snapshot that ZFS holds" "." DELETE "/vms/$VM/snapshots/one"
has one "a snapshot that could not be deleted stays in the list"
zfs release keep "$snap"
does "it is deleted later" DELETE "/vms/$VM/snapshots/one"
has "" "and leaves the list"
check "and the storage" [ -z "$(zfs list -Hrt snapshot -o name tank)" ]
does "another one" POST "/vms/$VM/snapshots" '{"name":"two","include_ram":false}'
zfs destroy "${snap%@*}@two" || fail "zfs destroy"
does "one that was removed by hand can be deleted" DELETE "/vms/$VM/snapshots/two"
has "" "and leaves the list too"
incremental_on tank

does "an LVM-Thin storage" POST /storage/lvmthin "{\"name\":\"thin\",\"device\":\"$(d 7)\"}"
vm_on thin
does "a snapshot on LVM" POST "/vms/$VM/snapshots" '{"name":"one","include_ram":false}'
does "it is deleted" DELETE "/vms/$VM/snapshots/one"
does "another one" POST "/vms/$VM/snapshots" '{"name":"two","include_ram":false}'
lvremove -qq -f "thin/$(lvs --noheadings -o lv_name thin | tr -d ' ' | grep '_snap_two$')" || fail "lvremove"
does "one that was removed by hand can be deleted" DELETE "/vms/$VM/snapshots/two"
has "" "and leaves the list"
incremental_on thin

vm_on local
does "a snapshot on a normal disk" POST "/vms/$VM/snapshots" '{"name":"one","include_ram":false}'
has one "it is in the list"
does "it is deleted" DELETE "/vms/$VM/snapshots/one"
has "" "and leaves the list"

# --- the download of an ISO -------------------------------------------------------

mkdir -p /root/iso /root/web
head -c 40M /dev/urandom > /root/iso/data
genisoimage -quiet -o /root/web/slow.iso /root/iso || fail "genisoimage"
cat > /root/slow.py <<'END'
import http.server, os, time
class Slow(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        path = "/root/web" + self.path
        self.send_response(200); self.send_header("Content-Length", str(os.path.getsize(path))); self.end_headers()
        with open(path, "rb") as f:
            while part := f.read(1 << 20):
                self.wfile.write(part); time.sleep(0.25)
http.server.ThreadingHTTPServer(("", 8088), Slow).serve_forever()
END
python3 /root/slow.py >/dev/null 2>&1 &
sleep 1
here="$(hostname -I | tr ' ' '\n' | grep -m1 '^10\.0\.2\.')"
isos() { api GET /storage/isos | python3 -c 'import json,sys; print(" ".join(i["name"] for i in json.load(sys.stdin)["data"]))'; }
# The browser is closed after three seconds; all of it takes ten.
curl -sk --max-time 3 -b /root/cookie -X POST -H 'content-type: application/json' -d "{\"url\":\"http://$here:8088/slow.iso\",\"filename\":\"slow.iso\"}" "$P/storage/isos/download" >/dev/null
[ -z "$(isos)" ] || fail "half an ISO is in the list"
ok "an ISO on its way is not in the list"
for _ in $(seq 30); do [ "$(isos)" = slow.iso ] && break; sleep 1; done
[ "$(isos)" = slow.iso ] || fail "the download ended with the browser"
check "it arrives although the browser was closed" cmp /root/web/slow.iso /var/lib/timely/isos/slow.iso
check "and leaves nothing behind" sh -c '[ -z "$(ls -A /var/lib/timely/isos/.uploads)" ]'
cp /root/web/slow.iso /root/web/slow.tar.gz
templates() { api GET /storage/lxc-templates | python3 -c 'import json,sys; print(" ".join(i["name"] for i in json.load(sys.stdin)["local"]))'; }
curl -sk --max-time 3 -b /root/cookie -X POST -H 'content-type: application/json' -d "{\"url\":\"http://$here:8088/slow.tar.gz\",\"filename\":\"slow.tar.gz\"}" "$P/storage/lxc-templates/download-url" >/dev/null
[ -z "$(templates)" ] || fail "half a template is in the list"
ok "nor is a container template"
for _ in $(seq 30); do [ "$(templates)" = slow.tar.gz ] && break; sleep 1; done
[ "$(templates)" = slow.tar.gz ] || fail "the download of the template ended with the browser"
check "it arrives as well" cmp /root/web/slow.tar.gz /var/lib/timely/template/cache/slow.tar.gz
refuses "an address of the host itself" "loopback" POST /storage/isos/download '{"url":"http://127.0.0.1:8088/slow.iso","filename":"own.iso"}'
ok "an address of the host itself is refused"
kill %1 2>/dev/null
exit 0
