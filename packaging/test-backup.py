#!/usr/bin/env python3
"""Backups on a machine with the panel installed.

  test-backup.py PASSWORD [PART…]

Runs as root. PASSWORD is that of root in the panel. In the template cache there
has to be a small container as container.tar.gz. Guests are made and removed here.
"""
import glob, hashlib, http.cookiejar, http.server, json, os, subprocess, sys, threading, time, urllib.error, urllib.request

password = sys.argv[1]
parts = sys.argv[2:]
PANEL = os.environ.get("PANEL", "http://127.0.0.1:85")
IMAGES, BACKUPS = "/var/lib/timely/images", "/var/lib/timely/backups"
browser = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
began = time.monotonic()


def ok(what): print(f"ok    {time.monotonic() - began:5.0f}  {what}", flush=True)
def fail(what):
    print(f"FAIL  {time.monotonic() - began:5.0f}  {what}", flush=True)
    sys.exit(1)
def check(right, what): ok(what) if right else fail(what)
def wanted(part): return not parts or part in parts


def sh(command, check=True):
    done = subprocess.run(["bash", "-c", command], capture_output=True, text=True)
    if check and done.returncode: fail(f"{command[:200]}: {(done.stdout + done.stderr)[-600:]}")
    return done.stdout.strip()


def call(method, path, body=None):
    request = urllib.request.Request(PANEL + "/api/v1" + path, None if body is None else json.dumps(body).encode(), {"content-type": "application/json"}, method=method)
    try:
        with browser.open(request, timeout=1200) as answer: status, text = answer.status, answer.read()
    except urllib.error.HTTPError as answer: status, text = answer.code, answer.read()
    try: return status, json.loads(text)
    except ValueError: return status, text


def does(what, *request):
    status, answer = call(*request)
    if status >= 300: fail(f"{what or request}: {status} {answer}")
    if what: ok(what)
    return answer.get("data", answer) if isinstance(answer, dict) else answer


def until(seconds, what, right):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if right(): return ok(what)
        time.sleep(0.5)
    fail(what)


def task(tid, seconds=900):
    """What a task ended with."""
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        it = next((t for t in does("", "GET", "/tasks") if t["id"] == tid), None)
        if it and it["status"] not in ("running", "queued"): return it
        time.sleep(0.2)
    fail(f"task {tid} does not end")


def new_vm(name, **more):
    vm = does("", "POST", "/vms", {"name": name, "cores": 1, "memory_mb": 128, "disk_gb": 1, "bridge": "vmbr0"} | more)
    return vm.get("id") or vm["config"]["id"]


def disk(vm, n=0): return f"{IMAGES}/vm-{vm}.qcow2" if n == 0 else f"{IMAGES}/vm-{vm}-disk-{n}.qcow2"
def content(vm, n=0):
    """The disk as the guest sees it."""
    seen = hashlib.sha256()
    raw = f"/var/tmp/content-{vm}.raw"
    sh(f"qemu-img convert -U -O raw {disk(vm, n)} {raw}")
    with open(raw, "rb") as f:
        while block := f.read(1 << 20): seen.update(block)
    size = os.path.getsize(raw)
    os.remove(raw)
    return size, seen.hexdigest()


def write(vm, at_mb, mb, n=0):
    """Random data in the disk of a VM that is off."""
    sh(f"head -c {mb}M /dev/urandom > /var/tmp/w.bin && qemu-io -f qcow2 -c 'write -s /var/tmp/w.bin {at_mb}M {mb}M' {disk(vm, n)} && rm /var/tmp/w.bin")


def backup(kind, guest, **options):
    began = time.monotonic()
    query = "&".join(f"{k}={v}" for k, v in options.items())
    before = {b["name"] for b in does("", "GET", "/backups")}
    answer = does("", "POST", f"/{kind}/{guest}/backup?{query}")
    if answer.get("task_id"):
        ended = task(answer["task_id"])
        if ended["status"] != "ok" and "Created" not in str(ended): fail(f"backup of {guest}: {ended}")
    new = [b["name"] for b in does("", "GET", "/backups") if b["name"] not in before]
    if len(new) != 1: fail(f"backup of {guest}: {answer} {new}")
    return new[0], time.monotonic() - began


def restore(name, **options):
    began = time.monotonic()
    answer = does("", "POST", f"/backups/{name}/restore", options)
    return answer, time.monotonic() - began


def running(vm): return next(v["status"] for v in does("", "GET", "/vms") if (v.get("id") or v["config"]["id"]) == vm) == "running"
def drop(vm):
    sh(f"timely vm stop {vm} --force; true", check=False)
    does("", "DELETE", f"/vms/{vm}?confirm={vm}")


def kill_panel():
    """As a power failure would end it, and start it again."""
    if sh("systemctl is-active timely-daemon", check=False) == "active":
        sh("systemctl kill -s KILL timely-daemon timely-ha; systemctl reset-failed timely-daemon timely-ha; systemctl start timely-daemon timely-ha")
    else:
        sh(os.environ["RESTART"])
    until(60, "the panel is there again", lambda: sh("curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:85/api/v1/health", check=False) == "200")


# A disk that does nothing but read itself, as a system that starts would.
READS = bytes.fromhex("31c08ed8be107cb442b280cd13ebf8" + "00" + "10004000" + "00000010" + "00" * 8).ljust(510, b"\0") + b"\x55\xaa"
def make_bootable(vm):
    with open("/var/tmp/w.bin", "wb") as f: f.write(READS)
    sh(f"qemu-io -f qcow2 -c 'write -s /var/tmp/w.bin 0 512' {disk(vm)} && rm /var/tmp/w.bin")


does("root signs in", "POST", "/auth/login", {"username": "root", "password": password, "realm": "pam"})
options = does("", "GET", "/datacenter/options")

if wanted("speed"):
    vm = new_vm("speed")
    write(vm, 100, 60)
    before = content(vm)
    fast, quick = backup("vms", vm)
    ok(f"without a limit a backup takes {quick:.1f} s")
    limited, took = backup("vms", vm, speed_limit_mbps=20)
    # Copied, packed and read for its checksum: three times 60 MB.
    check(8 < took < 25, f"with 20 MB/s for the job {took:.1f} s")
    does("", "PUT", "/datacenter/options", options | {"speed_limit_mbps": 30})
    _, took = backup("vms", vm, speed_limit_mbps=500)
    check(5.5 < took < 20, f"with 30 MB/s for the host {took:.1f} s, also when the job asks for more")
    answer, took = restore(limited, target_id=vm + 50)
    # Read twice and unpacked.
    check(took > 5 and content(vm + 50) == before, f"a restore takes {took:.1f} s, and the disk is the same")
    does("", "PUT", "/datacenter/options", options)
    answer, took = restore(fast, target_id=vm + 51, speed_limit_mbps=20)
    check(took > 8 and content(vm + 51) == before, f"with 20 MB/s for the job {took:.1f} s, and the disk is the same")

    does("", "POST", f"/vms/{vm}/start", {})
    until(30, "the VM runs", lambda: running(vm))
    live, took = backup("vms", vm, speed_limit_mbps=20)
    check(8 < took < 30, f"a VM that runs is copied with the limit as well, without waiting for what is empty ({took:.1f} s)")
    check(running(vm) and "timely-copy" not in sh(f"timely vm monitor {vm} 'info block-jobs' 2>&1; true"), "it still runs, and nothing of the copy is left")
    restore(live, target_id=vm + 52)
    check(content(vm + 52) == before, "and is the same")
    for v in (vm, vm + 50, vm + 51, vm + 52): drop(v)

    does("", "POST", "/containers", {"name": "speedct", "dist": "alpine", "release": "x", "local_template": "container.tar.gz", "disk_gb": 1, "memory_mb": 128, "cores": 1, "password": "first pass:1", "unprivileged": True, "bridge": "vmbr0"})
    sh("timely ct start speedct")
    until(30, "a container runs", lambda: "RUNNING" in sh("lxc-info -n speedct -s", check=False))
    sh("head -c 50M /dev/urandom | lxc-attach -n speedct -- sh -c 'cat > /root/data; sync'")
    seen = sh("lxc-attach -n speedct -- sha256sum /root/data")
    name, took = backup("containers", "speedct", speed_limit_mbps=20, mode="suspend")
    check(took > 4.5, f"a container with 20 MB/s takes {took:.1f} s")
    answer, took = restore(name, target_name="speedct2", speed_limit_mbps=20)
    sh("timely ct start speedct2")
    until(30, "it runs", lambda: "RUNNING" in sh("lxc-info -n speedct2 -s", check=False))
    check(took > 4.5 and sh("lxc-attach -n speedct2 -- sha256sum /root/data") == seen, f"its restore takes {took:.1f} s, and the file in it is the same")
    status, answer = call("POST", "/containers/speedct/backup?speed_limit_mbps=999999999")
    check(status == 400, "a limit that is none is refused")
    for c in ("speedct", "speedct2"):
        sh(f"timely ct stop {c}", check=False)
        does("", "POST", f"/containers/{c}/destroy", {})
    for b in does("", "GET", "/backups"): does("", "DELETE", f"/backups/{b['name']}")

if wanted("restore-tests"):
    settings = does("", "GET", "/backups/restore-tests")["settings"]
    check(settings["enabled"] is False, "restore tests are off by default")
    told = []
    class Hook(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            told.append(self.rfile.read(int(self.headers["content-length"])).decode())
            self.send_response(200); self.end_headers()
        def log_message(self, *a): pass
    hook = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Hook)
    threading.Thread(target=hook.serve_forever, daemon=True).start()
    notify = does("", "GET", "/notifications")
    does("", "PUT", "/notifications", notify | {"enabled": True, "webhook_url": f"http://127.0.0.1:{hook.server_port}/", "alert_cooldown_minutes": 0})

    vm = new_vm("original")
    does("", "POST", f"/vms/{vm}/disks", {"size_gb": 1})
    make_bootable(vm)
    broken = new_vm("broken")
    does("", "POST", "/containers", {"name": "small", "dist": "alpine", "release": "x", "local_template": "container.tar.gz", "disk_gb": 1, "memory_mb": 128, "cores": 1, "password": "first pass:1", "unprivileged": True, "bridge": "vmbr0", "onboot": True})
    archive, _ = backup("vms", vm)
    backup("vms", broken)
    backup("containers", "small")
    does("", "POST", f"/vms/{vm}/start", {})
    until(30, "the VM itself runs", lambda: running(vm))
    pid = sh(f"cat /run/timely/vm-{vm}.pid")

    def everything():
        """All that belongs to guests, and what is in the settings of these."""
        files = sorted(f for d in (IMAGES, "/var/lib/timely/vms", "/var/lib/lxc", "/var/lib/timely/tpm") for f in glob.glob(d + "/*"))
        files += [f for f in glob.glob("/var/tmp/timely-*") + glob.glob("/var/lib/timely/restore-test-running.json")]
        return files, [open(f).read() for f in (f"/var/lib/timely/vms/{vm}.json", f"/var/lib/timely/vms/{broken}.json", "/var/lib/lxc/small/config")]
    before = everything()

    def temporary():
        """The temporary VM: its number, and how QEMU was started."""
        for f in glob.glob("/var/lib/timely/vms/*.json"):
            try: config = json.load(open(f))
            except (OSError, ValueError): continue
            if str(config.get("name", "")).startswith("restore-test-"): return config["id"]
    def trial(guest):
        ended = task(does("", "POST", "/backups/restore-tests/run", {"guest": guest})["task_id"])
        result = does("", "GET", "/backups/restore-tests")["results"]["guests"].get(guest)
        return ended["status"] == "ok", (result or ended)

    does("", "PUT", "/backups/restore-tests", settings | {"wait_seconds": 30})
    tid = does("", "POST", "/backups/restore-tests/run", {"guest": f"vm:{vm}"})["task_id"]
    until(60, "a backup of a VM is started as a temporary one", lambda: (t := temporary()) and os.path.exists(f"/run/timely/vm-{t}.pid"))
    number = temporary()
    line = open(f"/proc/{sh(f'cat /run/timely/vm-{number}.pid')}/cmdline").read().replace("\0", " ")
    check("-nic none" in line and "-netdev" not in line and "vfio" not in line and f"vm-{number}.qcow2" in line and f"vm-{vm}" not in line, "without a network, and with disks of its own")
    check(task(does("", "POST", "/backups/restore-tests/run", {})["task_id"])["status"] != "ok", "a second one does not begin meanwhile")
    ended = task(tid)
    result = does("", "GET", "/backups/restore-tests")["results"]["guests"][f"vm:{vm}"]
    check(ended["status"] == "ok" and result["ok"] and result["archive"] == archive, f"it starts: {result['text']}")
    check(everything() == before and running(vm) and sh(f"cat /run/timely/vm-{vm}.pid") == pid, "it is gone, and the original is untouched and still runs")
    good, result = trial(f"vm:{broken}")
    check(not good and "does not boot" in result["text"] and everything() == before, f"one that does not boot is found: {result['text']}")
    until(10, "a notification tells it", lambda: any(f"vm:{broken}" in t for t in told))
    good, result = trial("ct:small")
    check(good and everything() == before, f"a container: {result['text']}")
    name = result["archive"]
    size = os.path.getsize(f"{BACKUPS}/{name}")
    with open(f"{BACKUPS}/{name}", "r+b") as f:
        f.seek(size // 2)
        old = f.read(64)
        f.seek(size // 2)
        f.write(bytes(b ^ 255 for b in old))
    good, result = trial("ct:small")
    check(not good and everything() == before, f"an archive that is damaged is found: {result['text'][:150]}")
    with open(f"{BACKUPS}/{name}", "r+b") as f:
        f.seek(size // 2)
        f.write(old)
    sh("mkdir -p /srv/tight; mount -t tmpfs -o size=8M none /srv/tight")
    does("", "POST", "/storage/pools", {"id": "tight", "kind": "dir", "target": "/srv/tight", "content": "images,rootdir"})
    does("", "PUT", "/backups/restore-tests", settings | {"wait_seconds": 30, "target_storage": "tight"})
    good, result = trial("ct:small")
    check(not good and "not tried: it needs" in result["text"] and everything() == before, f"without enough space nothing is begun: {result['text']}")
    does("", "PUT", "/backups/restore-tests", settings | {"wait_seconds": 30})
    does("", "DELETE", "/storage/pools/tight")
    sh("umount /srv/tight; rmdir /srv/tight")

    # The machine loses its power at one moment or another.
    write(broken, 0, 300)
    backup("vms", broken)
    before = everything()
    for guest, moment, when in (
        (f"vm:{broken}", "it is unpacked", lambda: any(glob.glob(d + "/images/*") for d in glob.glob("/var/tmp/timely-vmrest*"))),
        (f"vm:{vm}", "it runs", lambda: (t := temporary()) and os.path.exists(f"/run/timely/vm-{t}.pid")),
        ("ct:small", "its disk is filled", lambda: glob.glob(f"{IMAGES}/ct-restore-test-*")),
        ("ct:small", "it runs", lambda: "restore-test" in sh("lxc-ls --running", check=False)),
    ):
        does("", "POST", "/backups/restore-tests/run", {"guest": guest})
        end = time.monotonic() + 60
        while not when():
            if time.monotonic() > end: fail(f"{guest}: never came to where {moment}")
            time.sleep(0.02)
        kill_panel()
        def clean():
            now = everything()
            # The working directory of a restore is removed an hour later.
            return ([f for f in now[0] if not f.startswith("/var/tmp/")], now[1]) == ([f for f in before[0] if not f.startswith("/var/tmp/")], before[1])
        until(100, f"when it ends while {moment}, the temporary guest is removed later", clean)
        sh("rm -rf /var/tmp/timely-vmrest*")
    check(running(vm) and sh(f"cat /run/timely/vm-{vm}.pid") == pid, "the original runs all the time")

    does("", "PUT", "/backups/restore-tests", settings | {"wait_seconds": 30, "enabled": True, "guests": ["ct:small"]})
    at = lambda: does("", "GET", "/backups/restore-tests")["results"]["guests"]["ct:small"]["at"]
    earlier = at()
    until(150, "with a schedule it goes by itself", lambda: at() > earlier)
    check(everything()[1] == before[1] and temporary() is None, "and leaves nothing")
    does("", "PUT", "/backups/restore-tests", settings)
    does("", "PUT", "/notifications", notify)
    for v in (vm, broken): drop(v)
    does("", "POST", "/containers/small/destroy", {})
    for b in does("", "GET", "/backups"): does("", "DELETE", f"/backups/{b['name']}")

if wanted("schedules"):
    ROUNDS = "/var/lib/timely/backup-rounds.json"
    zone = os.path.realpath("/etc/localtime")
    # Far enough from UTC that the hours differ.
    sh("ln -sfn /usr/share/zoneinfo/Asia/Jakarta /etc/localtime")
    good, bad = new_vm("good"), new_vm("bad")
    sh(f"mv {disk(bad)} {disk(bad)}.away")
    does("", "POST", "/resource-pools", {"id": "both", "vms": [good, bad]})
    does("", "POST", "/schedules", {"target_type": "vm", "selection_mode": "pool", "pool": "both", "interval_hours": 24, "keep_last": 2,
                                    "start_time": sh("TZ=Asia/Jakarta date +%H:%M")})
    schedule = lambda: does("", "GET", "/schedules")[0]
    number = schedule()["id"]
    names = lambda vm: sorted(b["name"] for b in does("", "GET", "/backups") if b["name"].startswith(f"timely-backup-vm-{vm}-"))

    def later(field, seconds):
        """As if so much time had passed since then."""
        with open(ROUNDS) as f: rounds = json.load(f)
        for one in rounds.values(): one[field] -= seconds
        with open(ROUNDS, "w") as f: json.dump(rounds, f)

    def turn(what, status):
        """The service starts again and looks at the schedules at once."""
        before = schedule()["last_attempt"]
        time.sleep(1.1)
        sh(os.environ.get("TICK", "systemctl reset-failed timely-ha; systemctl restart timely-ha"))
        until(90, what, lambda: schedule()["last_attempt"] > before and schedule()["last_status"] == status)

    turn("a schedule starts by the clock of the host, and one of two guests fails", "failed")
    first = names(good)
    check(len(first) == 1 and not names(bad) and f"VM {bad}" in schedule()["last_error"], "the other one has its backup, and the message names the guest")
    for n in range(3):
        later("tried", 3700)
        turn(f"an hour later it is tried again ({n + 1})", "failed")
        if names(good) != first: fail(f"the backups of the other one changed: {names(good)}")
    ok("the backups of the other one stay as they are")
    sh(f"mv {disk(bad)}.away {disk(bad)}")
    later("tried", 3700)
    turn("when it can be read the schedule succeeds", "ok")
    check(names(good) == first and len(names(bad)) == 1, "with one backup for each")

    sh("printf '#!/bin/sh\\n[ -e /var/tmp/remote-works ] || exit 1\\necho \"$2\" >> /var/tmp/remote-works\\n' > /usr/local/bin/rclone; chmod +x /usr/local/bin/rclone")
    remote = does("", "GET", "/backups/remote-config")
    does("", "PUT", "/backups/remote-config", {"kind": "rclone", "bucket_or_path": "there:", "auto_sync": True})
    later("started", 24 * 3600)
    turn("a day later both have another one, which cannot be copied away", "failed")
    second = names(good), names(bad)
    check([len(n) for n in second] == [2, 2] and "Remote sync" in schedule()["last_error"], "they are there all the same")
    sh("touch /var/tmp/remote-works")
    later("tried", 3700)
    turn("later they are copied", "ok")
    sent = sorted(os.path.basename(line) for line in sh("cat /var/tmp/remote-works").splitlines())
    check((names(good), names(bad)) == second and sent == sorted(n[-1] for n in second), "the same ones, each once")
    does("somebody runs the schedule", "POST", f"/schedules/{number}/run", {})
    third = names(good), names(bad)
    check(all(len(n) == 2 and n[-1] not in o for n, o in zip(third, second)), "then every guest has a new one, and two of three stay")
    does("", "DELETE", f"/schedules/{number}")
    does("", "PUT", "/backups/remote-config", {"kind": "none"})
    sh("rm -f /usr/local/bin/rclone /var/tmp/remote-works")

    does("", "POST", "/containers", {"name": "small", "dist": "alpine", "release": "x", "local_template": "container.tar.gz", "disk_gb": 1, "memory_mb": 128, "cores": 1, "password": "first pass:1", "unprivileged": True, "bridge": "vmbr0"})
    call("POST", "/containers/small/start", {})
    runs = lambda: "RUNNING" in sh("lxc-info -n small -sH", check=False)
    until(30, "a container runs", runs)
    does("", "POST", "/schedules", {"target_type": "ct", "ct_name": "small", "mode": "stop", "interval_hours": 24, "enabled": False})
    does("it is stopped for its backup", "POST", f"/schedules/{schedule()['id']}/run", {})
    check(runs(), "and runs again")
    sh("echo 'lxc.hook.pre-start = /bin/false' >> /var/lib/lxc/small/config")
    status, answer = call("POST", f"/schedules/{schedule()['id']}/run", {})
    check(status == 400 and "did not start again" in str(answer), "if it does not, the schedule says so")
    does("", "DELETE", f"/schedules/{schedule()['id']}")
    does("", "POST", "/containers/small/destroy?force=1", {})
    does("", "DELETE", "/resource-pools/both")
    for v in (good, bad): drop(v)
    for b in does("", "GET", "/backups"): does("", "DELETE", f"/backups/{b['name']}")
    sh(f"ln -sfn {zone} /etc/localtime")

if wanted("incremental"):
    PACKS = f"{BACKUPS}/.incremental"
    packs = lambda: sorted(glob.glob(f"{PACKS}/*.pack"))
    def stored(name): return next(b["size_bytes"] for b in does("", "GET", "/backups") if b["name"] == name)
    kept = {}
    def step(what, least, most, **options):
        """Another incremental backup, and how much was stored for it in MB."""
        kept_now = (content(vm), content(vm, 1))
        name, _ = backup("vms", vm, incremental=1, **options)
        kept[name] = kept_now
        size = stored(name) / 1e6
        check(name.endswith(".vminc") and least <= size <= most, f"{what}: {size:.1f} MB are stored")
        return name
    def same(name, what):
        restore(name, target_id=vm + 100)
        now = (content(vm + 100), content(vm + 100, 1))
        drop(vm + 100)
        check(now == kept[name], f"{what}: both disks are the same, byte for byte")
    def refused(name, what):
        status, answer = call("POST", f"/backups/{name}/restore", {"target_id": vm + 100})
        check(status == 400 and not glob.glob(f"{IMAGES}/vm-{vm + 100}*") and not os.path.exists(f"/var/lib/timely/vms/{vm + 100}.json"), f"{what}: {answer['error'][:150]}")

    vm = new_vm("changes")
    does("", "POST", f"/vms/{vm}/disks", {"size_gb": 1})
    make_bootable(vm)
    write(vm, 50, 80)
    write(vm, 10, 40, 1)
    full, _ = backup("vms", vm)
    check(full.endswith(".tar.zst"), "a backup is a full one unless something else is asked for")
    first = step("the first incremental one has everything", 115, 130)
    second = step("without a change", 0, 0.2)
    write(vm, 60, 5)
    write(vm, 700, 3, 1)
    third = step("after 8 MB were written", 8, 11)
    for name, what in ((first, "the first"), (second, "the second"), (third, "the third")): same(name, what)

    does("", "POST", f"/vms/{vm}/start", {})
    until(30, "the VM runs", lambda: running(vm))
    live = step("while the VM runs", 0, 0.2)
    same(live, "a backup of a VM that runs")
    sh(f"timely vm stop {vm} --force; kill -9 $(cat /run/timely/vm-{vm}.pid 2>/dev/null) 2>/dev/null; true", check=False)
    until(30, "it is off", lambda: not running(vm))

    does("", "POST", f"/vms/{vm}/snapshots", {"name": "before"})
    write(vm, 300, 6)
    with_change = step("after a snapshot and 6 MB", 6, 8)
    does("", "POST", f"/vms/{vm}/snapshots/before/rollback", {})
    back = step("after it was rolled back", 0, 9)
    check(kept[back] == kept[live], "the disk is what it was")
    does("", "DELETE", f"/vms/{vm}/snapshots/before")
    write(vm, 310, 2)
    gone = step("after the snapshot was removed and 2 MB", 2, 4)
    for name, what in ((with_change, "with the snapshot"), (back, "rolled back"), (gone, "without the snapshot")): same(name, what)

    does("", "POST", f"/vms/{vm}/resize", {"size_gb": 2})
    write(vm, 1500, 4)
    larger = step("a larger disk", 4, 6)
    same(larger, "the larger disk")
    same(gone, "and one from before")

    for name in (first, second, back): does("", "DELETE", f"/backups/{name}")
    same(third, "after others were removed, one from the middle")
    same(larger, "and the last one")

    pack = f"{PACKS}/{first[:-6]}.pack"
    check(os.path.exists(pack), "blocks that others need are still there")
    with open(pack, "r+b") as f:
        f.seek(os.path.getsize(pack) // 2)
        old = f.read(1)
        f.seek(-1, 1)
        f.write(bytes([old[0] ^ 8]))
    refused(larger, "with one wrong bit nothing is restored")
    status, answer = call("POST", f"/backups/{larger}/verify", {})
    check("false" in json.dumps(answer) or status >= 400, "a check finds it")
    healed = step("the next one stores everything again", 120, 150)
    same(healed, "it")
    os.remove(pack)
    refused(gone, "nor when a part is missing")
    after = step("the next one needs nothing of that", 0, 0.2)
    same(after, "it")

    # The machine loses its power while new blocks are written.
    write(vm, 800, 200)
    for moment in ("part", "copy"):
        does("", "POST", f"/vms/{vm}/backup?incremental=1&speed_limit_mbps=20")
        end = time.monotonic() + 60
        while not (glob.glob(f"{PACKS}/*.part") if moment == "part" else glob.glob("/var/tmp/timely-bak-vm*/images/*")):
            if time.monotonic() > end: fail("the backup does not begin")
            time.sleep(0.02)
        time.sleep(1)
        names = {b["name"] for b in does("", "GET", "/backups")}
        kill_panel()
        check({b["name"] for b in does("", "GET", "/backups")} == names, "a backup that was interrupted is not in the list")
    same(after, "one from before it")
    again = step("after that", 200, 330)
    check(not glob.glob(f"{PACKS}/*.part"), "what was left of it is gone")
    same(again, "it")
    sh("rm -rf /var/tmp/timely-bak-vm*")

    for what, request in (("encrypted", ("POST", f"/backups/{again}/encrypt", {})), ("downloaded", ("GET", f"/backups/{again}/download"))):
        status, answer = call(*request)
        check(status == 400 and "not one file" in str(answer), f"it cannot be {what} alone, and the message says why")
    check(f'"id": {vm}' in str(does("", "GET", f"/backups/{again}/config")).replace("\\", "") or str(vm) in str(call("GET", f"/backups/{again}/config")), "its settings can be looked at")

    for b in does("", "GET", "/backups"): does("", "DELETE", f"/backups/{b['name']}")
    check(not packs(), "when all are removed nothing is left")
    schedule = does("", "POST", "/schedules", {"target_type": "vm", "vmid": vm, "interval_hours": 24, "keep_last": 2, "incremental": True})
    number = schedule.get("id") or next(s["id"] for s in does("", "GET", "/schedules"))
    states = []
    for turn in range(5):
        write(vm, 100 * turn + 100, 2)
        states.append((content(vm), content(vm, 1)))
        does("", "POST", f"/schedules/{number}/run", {})
        time.sleep(1.1)
    left = sorted(b["name"] for b in does("", "GET", "/backups"))
    check(len(left) == 2 and all(b.endswith(".vminc") for b in left), "a schedule keeps two of five")
    for name, state in zip(left, states[-2:]):
        kept[name] = state
        same(name, "one that is kept")
    settings = does("", "GET", "/backups/restore-tests")["settings"]
    does("", "PUT", "/backups/restore-tests", settings | {"wait_seconds": 30})
    ended = task(does("", "POST", "/backups/restore-tests/run", {"guest": f"vm:{vm}"})["task_id"])
    result = does("", "GET", "/backups/restore-tests")["results"]["guests"][f"vm:{vm}"]
    check(result["archive"] == left[-1] and "MB read" in result["text"], f"a restore test takes it as well: {result['text']}")
    does("", "PUT", "/backups/restore-tests", settings)
    does("", "DELETE", f"/schedules/{number}")
    drop(vm)
    for b in does("", "GET", "/backups"): does("", "DELETE", f"/backups/{b['name']}")
    check(not packs(), "nothing is left")

check(not does("", "GET", "/vms") and not glob.glob("/var/lib/timely/vms/*.json"), "no VM of the tests is left")
print("Everything passed")
