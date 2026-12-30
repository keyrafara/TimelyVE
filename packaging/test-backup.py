#!/usr/bin/env python3
"""Backups on a machine with the panel installed.

  test-backup.py PASSWORD [PART…]

Runs as root. PASSWORD is that of root in the panel. In the template cache there
has to be a small container as container.tar.gz. Guests are made and removed here.
"""
import hashlib, http.cookiejar, json, os, subprocess, sys, time, urllib.error, urllib.request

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
    sh(f"head -c {mb}M /dev/urandom > /var/tmp/w.bin; qemu-io -f qcow2 -c 'write -s /var/tmp/w.bin {at_mb}M {mb}M' {disk(vm, n)}; rm /var/tmp/w.bin")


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

print("Everything passed")
