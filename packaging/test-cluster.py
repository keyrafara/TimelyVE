#!/usr/bin/env python3
"""The second half of test-cluster.sh: starts the machines and tries things with them."""
import json, os, re, signal, socket, subprocess, sys, threading, time

WORK, PORT, SLOW = os.environ["WORK"], int(os.environ["PORT"]), float(os.environ["SLOW"])
BEGAN = time.monotonic()
PASSWORD = "rootpw12345"
NODES = (1, 2, 3)
machines = {}


def say(word, what): print(f"{word:5} {time.monotonic() - BEGAN:6.0f}  {what}", flush=True)
def ok(what): say("ok", what)
def fail(what):
    say("FAIL", what)
    for n in NODES:
        print(f"--- n{n}", on(n, "journalctl -b --no-pager -n 40 -u timely-ha -u timely-daemon -u timely-guests -o short-monotonic; timely ha; cat /var/lib/timely/ha-owners.json; lxc-ls -f; ls /dev/watchdog* /run/timely/ha-armed; timely cluster status", check=False)[-5000:], flush=True)
    stop_all()
    sys.exit(1)
def check(right, what): ok(what) if right else fail(what)


def start(n):
    """Switch a machine on."""
    kvm = os.access("/dev/kvm", os.W_OK)
    cluster = f"socket,id=c,mcast=230.0.0.77:{PORT + 9}"
    machines[n] = subprocess.Popen(
        ["qemu-system-x86_64", "-M", "q35", *(["-accel", "kvm", "-cpu", "host"] if kvm else ["-accel", "tcg,thread=multi", "-cpu", "Nehalem"]), "-smp", "2", "-m", "1500" if n == 0 else "3000",
         "-netdev", f"user,id=n,hostfwd=tcp:127.0.0.1:{PORT + n}-:22", "-device", "virtio-net-pci,netdev=n",
         "-netdev", cluster, "-device", f"virtio-net-pci,netdev=c,id=card,mac=52:54:00:77:00:0{n}", "-device", "virtio-rng-pci", "-display", "none",
         "-drive", f"file={WORK}/n{n}.qcow2,if=virtio,cache=writeback", "-drive", f"file={WORK}/seed{n}.img,format=raw,if=virtio",
         "-qmp", f"unix:{WORK}/qmp{n},server,nowait", "-serial", f"file:{WORK}/serial{n}.log"], stdout=open(f"{WORK}/qemu{n}.log", "a"), stderr=subprocess.STDOUT)


def power_off(n):
    """As if somebody pulls the plug."""
    machines[n].kill()
    machines[n].wait()


def stop_all():
    for m in machines.values(): m.kill()


def cable(n, plugged):
    """The network of the cluster. The way of this test into the machine stays."""
    with socket.socket(socket.AF_UNIX) as s:
        s.connect(f"{WORK}/qmp{n}")
        f = s.makefile("rw")
        f.readline()
        for command in ({"execute": "qmp_capabilities"}, {"execute": "set_link", "arguments": {"name": "card", "up": plugged}}):
            f.write(json.dumps(command) + "\n")
            f.flush()
            while "return" not in (answer := json.loads(f.readline())):
                if "error" in answer: fail(f"the cable of n{n}: {answer}")


def on(n, command, seconds=120, check=True, data=None):
    ssh = ["ssh", "-q", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "ConnectTimeout=5", "-o", "ServerAliveInterval=5", "-i", f"{WORK}/key", "-p", str(PORT + n), "root@127.0.0.1", command]
    try: done = subprocess.run(ssh, capture_output=True, text=True, timeout=seconds * SLOW, input=data)
    except subprocess.TimeoutExpired: done = subprocess.CompletedProcess(ssh, 124, "", "no answer in time")
    if check and done.returncode: fail(f"n{n}: {command[:200]}: {done.returncode} {(done.stdout + done.stderr)[-1500:]}")
    return done.stdout.strip() if done.returncode == 0 or not check else ""


def send(n, file, to): subprocess.run(["scp", "-q", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-i", f"{WORK}/key", "-P", str(PORT + n), file, f"root@127.0.0.1:{to}"], check=True)


def api(n, method, path, body=None, token=None, seconds=600):
    """Status and answer, asked on the host itself."""
    who = f"-H 'authorization: {token}'" if token else "-b /root/cookie"
    out = on(n, f"curl -sk -w '\\n%{{http_code}}' --max-time {seconds} -X {method} {who} -H 'content-type: application/json' {'-d @-' if body is not None else ''} 'https://127.0.0.1:8006/api/v1{path}'", seconds + 20, False, json.dumps(body) if body is not None else None)
    text, _, status = out.rpartition("\n")
    try: return int(status), json.loads(text)
    except ValueError: return int(status) if status.isdigit() else 0, text


def does(what, *request, **more):
    status, answer = api(*request, **more)
    if not 200 <= status < 300: fail(f"{what or request[1:3]}: {status} {answer}")
    if what: ok(what)
    return answer.get("data", answer) if isinstance(answer, dict) else answer


def until(seconds, what, test):
    end = time.monotonic() + seconds * SLOW
    while time.monotonic() < end:
        try: found = test()
        except (ValueError, KeyError, TypeError, AttributeError, StopIteration, IndexError): found = None
        if found:
            ok(what)
            return found
        time.sleep(1)
    fail(what)


def in_parallel(work, items=NODES):
    threads = [threading.Thread(target=work, args=(i,)) for i in items]
    for t in threads: t.start()
    for t in threads: t.join()


def login(n):
    until(180, f"the panel of n{n} answers", lambda: on(n, f"curl -sk -o /dev/null -w '%{{http_code}}' -c /root/cookie -H 'content-type: application/json' -d '{{\"username\":\"root\",\"password\":\"{PASSWORD}\"}}' https://127.0.0.1:8006/api/v1/auth/login", check=False) == "200")


def up(n): return machines[n].poll() is None and on(n, "echo yes", 15, False) == "yes"
def boot(n): return on(n, "cat /proc/sys/kernel/random/boot_id", 15, False)
def runs(name): return [n for n in NODES if machines[n].poll() is None and on(n, f"lxc-info -n {name} -sH 2>/dev/null", 10, False) == "RUNNING"]
# Not only a process: one that waits for the rest of a move does not run.
def runs_vm(vm): return [n for n in NODES if machines[n].poll() is None and on(n, f"timely vm state {vm} 2>/dev/null", 10, False) == "running"]


class Watch(threading.Thread):
    """Looks all the time where a container runs."""
    def __init__(self, name):
        super().__init__(daemon=True)
        self.name_, self.seen, self.twice, self.lock = name, [], [], threading.Lock()
        self.now = {n: False for n in NODES}
        for n in NODES: threading.Thread(target=self.look, args=(n,), daemon=True).start()

    def look(self, n):
        # One connection that says every half second how it is.
        while True:
            ssh = subprocess.Popen(["ssh", "-q", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "ConnectTimeout=3", "-o", "ServerAliveInterval=2", "-o", "ServerAliveCountMax=2", "-i", f"{WORK}/key", "-p", str(PORT + n), "root@127.0.0.1", f"while sleep 0.5; do lxc-info -n {self.name_} -sH 2>/dev/null || echo no; done"], stdout=subprocess.PIPE, text=True)
            for line in ssh.stdout: self.note(n, line.strip() == "RUNNING")
            self.note(n, False)
            time.sleep(1)

    def note(self, n, runs):
        with self.lock:
            if self.now[n] == runs: return
            self.now[n] = runs
            where = [i for i in NODES if self.now[i]]
            self.seen.append((round(time.monotonic() - BEGAN), where))
            if len(where) > 1: self.twice.append(self.seen[-1])

    def check(self, what): check(not self.twice, f"{what}: it never ran twice" if not self.twice else f"{what}: it ran twice {self.twice}, {self.seen}")


def heard(n): return does("", n, "GET", "/cluster/heard")
def sync(): does("", 1, "POST", "/cluster/sync", {})
def container(name, **more): return {"name": name, "dist": "alpine", "release": "x", "local_template": "container.tar.gz", "disk_gb": 1, "memory_mb": 128, "cores": 1, "password": "first pass:1", "unprivileged": True} | more


# --- the machines ---------------------------------------------------------------

for n in (0, *NODES): start(n)
for n in (0, *NODES): until(300, f"n{n} is up", lambda: up(n))


def prepare(n):
    on(n, "cloud-init status --wait >/dev/null; true", 400, False)
    if n == 0:
        on(n, "export DEBIAN_FRONTEND=noninteractive; apt-get -qq update && apt-get -qq -y install nfs-kernel-server && mkdir -p /srv/shared && chmod 777 /srv/shared && echo '/srv/shared *(rw,sync,no_root_squash,no_subtree_check)' > /etc/exports && exportfs -ra", 900)
        return
    send(n, f"{WORK}/new.deb", "/root/new.deb")
    send(n, f"{WORK}/key", "/root/.ssh/id_ed25519")
    on(n, "chmod 600 /root/.ssh/id_ed25519; mkdir -p /var/lib/timely/template/cache")
    send(n, f"{WORK}/container.tar.gz", "/var/lib/timely/template/cache/")
    on(n, f"export DEBIAN_FRONTEND=noninteractive; apt-get -qq update && apt-get -qq -y install /root/new.deb nfs-common rsync {'' if n == 1 else 'zfsutils-linux'} > /root/install.log 2>&1 || {{ tail -20 /root/install.log; exit 1; }}; printf 'user=root\\npass={PASSWORD}\\n' > /etc/timely/admin.conf; systemctl restart timely-daemon timely-proxy", 1500)


in_parallel(prepare, (0, *NODES))
ok("the package is installed on all of them")
for n in NODES: login(n)

# --- one cluster ------------------------------------------------------------------

token = does("a cluster on n1", 1, "POST", "/cluster/create", {"cluster_name": "lab", "endpoint": "https://192.168.77.11:8006"})["join_token"]
for n in (2, 3): does(f"n{n} joins", n, "POST", "/cluster/join", {"name": "n1", "endpoint": "https://192.168.77.11:8006", "token": token})
until(60, "all hear each other", lambda: all(len(heard(n)) == 3 and all(s["silent_for"] < 15 for s in heard(n).values()) for n in NODES))
def storage(n): does("", n, "POST", "/storage/pools", {"id": "shared", "kind": "nfs", "target": "192.168.77.10:/srv/shared", "content": "images,rootdir"})
in_parallel(storage)
until(60, "all have the common storage", lambda: all("nfs" in on(n, "mount", check=False) for n in NODES))
sync()
does("", 2, "POST", "/access/roles", {"name": "ops", "privileges": ["VM.Audit", "VM.PowerMgmt"]})
does("", 3, "POST", "/users", {"username": "ann", "password": "password-1", "role": "PVEAuditor"})
does("", 1, "POST", "/resource-pools", {"id": "shop", "storage": ["local", "shared"], "limits": {"cores": 4, "memory_mb": 1024, "disk_gb": 9}})
shop = does("", 1, "POST", "/tokens", {"token_name": "shop", "role": "PVEPoolAdmin", "own_permissions": True})["token_header"]
does("", 1, "POST", "/acls", {"user": "root!shop", "path": "/pool/shop", "role": "PVEPoolAdmin"})
net = does("", 1, "POST", "/resource-pools/shop/networks", {"comment": "web"}, token=shop)["name"]
sync()
sync()
def common(n):
    pool = does("", n, "GET", "/resource-pools/shop", token=shop)
    return "ops" in str(does("", n, "GET", "/access/roles")) and "ann" in str(does("", n, "GET", "/users")) and pool["limits"]["memory_mb"] == 1024 and net in str(does("", n, "GET", "/resource-pools/shop/networks", token=shop))
until(90, "a role, a user, a pool, its token and its network, made on different nodes, are on all of them", lambda: all(common(n) for n in NODES))

# --- guests that move ---------------------------------------------------------------

does("a container in a private network", 1, "POST", "/containers", container("web", bridge=net), token=shop)
if runs("web") != [1]: does("", 1, "POST", "/containers/web/start", {}, token=shop)
until(60, "it runs on n1", lambda: runs("web") == [1])
does("", 1, "POST", "/nat", {"ct": "web", "guest_port": 22, "public_port": 2022}, token=shop)
sync()
status, answer = api(2, "POST", "/containers", container("web", bridge=net), token=shop)
check(status == 400 and "n1" in str(answer), "a name that another node has is refused")
does("it moves to n2", 1, "POST", "/containers/web/migrate", {"target_node": "n2", "restart": True})
until(60, "it runs there and only there", lambda: runs("web") == [2] and on(1, "ls /var/lib/lxc; ls /var/lib/timely/moving 2>/dev/null; true") == "")
pool = does("", 2, "GET", "/resource-pools/shop", token=shop)
rules = does("", 2, "GET", "/nat", token=shop)["rules"]
check(pool["cts"] == ["web"] and pool["usage"]["memory_mb"] == 128 and net in on(2, "cat /var/lib/lxc/web/config") and [r["public_port"] for r in rules] == [2022], "with its pool, its network and its public port")
until(60, "it has an address there", lambda: "10.201." in on(2, "lxc-info -n web -iH", check=False))
on(2, "timely ct stop web; lxc-destroy -n web 2>/dev/null; true", check=False)
does("", 2, "POST", "/containers/web/destroy", {}, token=shop) if "web" in on(2, "ls /var/lib/lxc") else None

vm = does("a VM", 1, "POST", "/vms", {"name": "v", "cores": 1, "memory_mb": 256, "disk_gb": 1, "bridge": "vmbr0", "onboot": True})
vm = vm.get("id") or vm["config"]["id"]
disk = f"/var/lib/timely/images/vm-{vm}.qcow2"
def content(n): return on(n, f"qemu-img convert -U -O raw {disk} /root/x.raw && sha256sum < /root/x.raw; rm -f /root/x.raw", 300)
on(1, f"qemu-img convert -O raw {disk} /root/x.raw; dd if=/dev/urandom of=/root/x.raw bs=1M count=60 seek=200 conv=notrunc status=none; qemu-img convert -O qcow2 /root/x.raw {disk}; rm /root/x.raw", 300)
before = content(1)
does("", 1, "POST", f"/vms/{vm}/start", {})
types = lambda n: on(n, "timely vm machine-types").split()
if on(1, "qemu-system-x86_64 --version") != on(2, "qemu-system-x86_64 --version"):
    status, answer = api(1, "POST", f"/vms/{vm}/migrate", {"target_node": "n2", "online": True})
    check(status == 400 and "machine type" in str(answer) and runs_vm(vm) == [1], "it does not go to another version of QEMU while it runs as a type that is not known there")
    on(1, f"kill -9 $(cat /run/timely/vm-{vm}.pid)")
    until(30, "it is off", lambda: runs_vm(vm) == [])
    both = max((m for m in types(1) if m in types(2) and re.fullmatch(r"pc-q35-\d+\.\d+", m)), key=lambda m: [int(x) for x in m[7:].split(".")])
    on(1, f"sed -i 's/\"machine\": *\"q35\"/\"machine\": \"{both}\"/' /var/lib/timely/vms/{vm}.json; grep -q '{both}' /var/lib/timely/vms/{vm}.json")
    does("", 1, "POST", f"/vms/{vm}/start", {})
does("it moves to n2 while it runs", 1, "POST", f"/vms/{vm}/migrate", {"target_node": "n2", "online": True, "speed_limit_mbps": 40})
until(60, "it runs there and only there", lambda: runs_vm(vm) == [2] and not on(1, f"ls {disk} /var/lib/timely/vms/{vm}.json 2>/dev/null; ls /var/lib/timely/moving; true"))
check(content(2) == before, "its disk is the same, byte for byte")
does("back to n1 while it runs", 2, "POST", f"/vms/{vm}/migrate", {"target_node": "n1", "online": True})
until(60, "it runs there and only there", lambda: runs_vm(vm) == [1] and content(1) == before)
does("and to n2 again", 1, "POST", f"/vms/{vm}/migrate", {"target_node": "n2", "online": True})
until(60, "it runs on n2", lambda: runs_vm(vm) == [2])
on(2, f"timely vm stop {vm}; kill -9 $(cat /run/timely/vm-{vm}.pid)", check=False)
until(30, "it is off", lambda: runs_vm(vm) == [])
does("it moves to n3 while it is off", 2, "POST", f"/vms/{vm}/migrate", {"target_node": "n3", "online": False})
check(content(3) == before and not on(2, f"ls {disk} 2>/dev/null; true"), "its disk is still the same")

# --- a host that dies while a guest moves ---------------------------------------------

does("", 3, "POST", f"/vms/{vm}/start", {})
until(30, "it runs on n3", lambda: runs_vm(vm) == [3])
on(3, f"nohup curl -sk -b /root/cookie -X POST -H 'content-type: application/json' -d '{{\"target_node\":\"n2\",\"online\":true}}' https://127.0.0.1:8006/api/v1/vms/{vm}/migrate > /root/move.log 2>&1 & for i in $(seq 300); do grep -qs switching /var/lib/timely/moving/*.json && break; sleep 0.1; done")
power_off(3)
start(3)
login(3)
until(120, "n3 lost its power in the middle: the VM runs once", lambda: len(runs_vm(vm)) == 1)
at = runs_vm(vm)[0]
time.sleep(70 * SLOW)
check(runs_vm(vm) == [at] and [n for n in NODES if on(n, f"ls /var/lib/timely/vms/{vm}.json 2>/dev/null; true")] == [at], f"and is on n{at} only")
on(at, f"timely vm stop {vm}; kill -9 $(cat /run/timely/vm-{vm}.pid)", check=False)
until(30, "it is off", lambda: runs_vm(vm) == [])

# --- a host that dies while an incremental backup is made --------------------------------

def dirty(mb): on(at, f"head -c {mb}M /dev/urandom > /root/w && qemu-io -f qcow2 -c 'write -s /root/w 400M {mb}M' {disk} && rm /root/w", 300)
def incremental(**options):
    old = backups()
    query = "&".join(f"{k}={v}" for k, v in options.items())
    does("", at, "POST", f"/vms/{vm}/backup?incremental=1&{query}")
    return old
def backups(): return {b["name"] for b in does("", at, "GET", "/backups")}
def new(old): return (backups() - old).pop() if backups() - old else None
def restored(name):
    does("", at, "POST", f"/backups/{name}/restore", {"target_id": 900})
    seen = on(at, "qemu-img convert -O raw /var/lib/timely/images/vm-900.qcow2 /root/x.raw && sha256sum < /root/x.raw; rm -f /root/x.raw", 300)
    does("", at, "DELETE", "/vms/900?confirm=1")
    return seen
was = content(at)
old = incremental()
until(180, "an incremental backup", lambda: new(old))
first = new(old)
on(at, "sync")
for wait in (0, 2, 4):
    dirty(150)
    old = incremental(speed_limit_mbps=25)
    on(at, "for i in $(seq 1200); do ls /var/lib/timely/backups/.incremental/*.part >/dev/null 2>&1 && break; sleep 0.1; done")
    time.sleep(wait)
    power_off(at)
    start(at)
    login(at)
    until(60, "the VM starts with the host", lambda: runs_vm(vm) == [at])
    on(at, f"timely vm stop {vm}; kill -9 $(cat /run/timely/vm-{vm}.pid)", check=False)
    until(30, "it is off", lambda: runs_vm(vm) == [])
    check(on(at, "ls /var/lib/timely/vms/900.json 2>/dev/null; true") == "", "a VM that was removed a moment before is not back")
    check(backups() == old, f"n{at} lost its power {wait} s after it began: the next one is not in the list")
    check(restored(first) == was, "the first one is still the disk, byte for byte")
is_now = content(at)
old = incremental()
until(300, "another one afterwards", lambda: new(old))
second = new(old)
check(restored(second) == is_now and restored(first) == was, "both are right, byte for byte")
check(on(at, "ls /var/lib/timely/backups/.incremental/*.part 2>/dev/null; true") == "", "and nothing of the others is left")
for name in (first, second): does("", at, "DELETE", f"/backups/{name}")
does("", at, "DELETE", f"/vms/{vm}?confirm=1&force=1")

# --- replication ------------------------------------------------------------------------

for n in (2, 3): on(n, "truncate -s 1G /root/tank.img; zpool create -f tank /root/tank.img")
on(2, "zfs create tank/data; head -c 5000000 /dev/urandom > /tank/data/file")
does("a replication from n2 to n3", 2, "POST", "/replication", {"dataset": "tank/data", "target_host": "192.168.77.13", "target_dataset": "tank/copy", "interval_mins": 5})
until(200, "its first copy is there", lambda: on(3, "sha256sum < /tank/copy/file 2>/dev/null", check=False)[:64] == on(2, "sha256sum < /tank/data/file")[:64])
on(2, "head -c 3000000 /dev/urandom > /tank/data/file2; sed -i 's/\"last_run\": [0-9]*/\"last_run\": 1/' /etc/timely/replication.json")
until(200, "and the next one", lambda: on(3, "sha256sum < /tank/copy/file2 2>/dev/null", check=False)[:64] == on(2, "sha256sum < /tank/data/file2")[:64])
check([on(n, f"zfs list -H -t snapshot -o name | grep -c timely-rep; true") for n in (2, 3)] == ["1", "1"], "and one snapshot is left on both sides")

# --- high availability --------------------------------------------------------------------

does("", 1, "PUT", "/ha/watchdog", {"softdog_enabled": True})
does("a container on the common storage", 1, "POST", "/containers", container("ha", storage="shared", bridge="vmbr0", onboot=True))
number = next(c["ctid"] for c in does("", 1, "GET", "/containers") if c["name"] == "ha")
does("with high availability", 1, "POST", "/ha", {"vmid": number, "resource_type": "ct", "ct_name": "ha", "desired_state": "started", "max_relocate": 9, "max_restart": 9})
until(90, "it runs on n1", lambda: runs("ha") == [1])
sync()
until(150, "the watchdog of every host is armed", lambda: all(s["armed"] for n in NODES for s in heard(n).values()))
watch = Watch("ha")
time.sleep(5)

boots = {n: boot(n) for n in NODES}
on(1, "export DEBIAN_FRONTEND=noninteractive; apt-get -qq -y install --reinstall /root/new.deb >/dev/null 2>&1", 600)
time.sleep(60 * SLOW)
check(boot(1) == boots[1] and runs("ha") == [1] and heard(2)["n1"]["armed"], "an update of the package restarts neither the host nor the guest, and the watchdog stays armed")

power_off(1)
off = time.monotonic()
until(180, "n1 has no power: another host starts it", lambda: runs("ha") in ([2], [3]))
new = runs("ha")[0]
say("", f"after {time.monotonic() - off:.0f} s, on n{new}")
start(1)
login(1)
time.sleep(60 * SLOW)
check(runs("ha") == [new], f"n1 is back, and leaves it there {'' if runs('ha') == [new] else runs('ha')}")
status, answer = api(1, "POST", "/containers/ha/start", {})
check(status >= 400, "also when somebody starts it there by hand")
watch.check("after a power failure")

boots = {n: boot(n) for n in NODES}
cable(new, False)
off = time.monotonic()
until(90, f"n{new} loses its network: its watchdog restarts it", lambda: boot(new) not in ("", boots[new]))
say("", f"after {time.monotonic() - off:.0f} s")
third = [n for n in NODES if n != new]
until(180, "another host starts it", lambda: any(runs("ha") == [n] for n in third))
now = runs("ha")[0]
time.sleep(20 * SLOW)
check(runs("ha") == [now], "the host without a network does not start it")
cable(new, True)
time.sleep(60 * SLOW)
check(runs("ha") == [now] and all(boot(n) == boots[n] for n in third), "nor when its network is back, and the others were not restarted")
watch.check("after a lost network")

boots = {n: boot(n) for n in NODES}
cable(now, False)
time.sleep(15)
cable(now, True)
time.sleep(80 * SLOW)
check(all(boot(n) == boots[n] for n in NODES) and runs("ha") == [now], "a short interruption changes nothing")

on(now, "touch /run/before; (sleep 1; systemctl reboot) >/dev/null 2>&1 &")
until(400, f"n{now} is restarted in order", lambda: boot(now) not in ("", boots[now]))
last = on(now, "journalctl -b -1 --no-pager -o short-monotonic | tail -400 | grep -ciE 'reached target.*(reboot|shutdown)|systemd-shutdown|Rebooting' ; true")
check(last not in ("", "0"), "it went down as usual, not by its watchdog")
until(240, "the container runs again", lambda: len(runs("ha")) == 1)
watch.check("after a restart")

login(now)
does("", now, "PUT", "/ha/watchdog", {"softdog_enabled": False})
sync()
boots = {n: boot(n) for n in NODES}
until(120, "the watchdog is off everywhere", lambda: not any(on(n, "ls /run/timely/ha-armed 2>/dev/null", check=False) for n in NODES))
time.sleep(60 * SLOW)
check(all(boot(n) == boots[n] for n in NODES), "and no host is restarted by it")
watch.check("in the end")
print("where it ran:", watch.seen)
stop_all()
print("Everything passed")
