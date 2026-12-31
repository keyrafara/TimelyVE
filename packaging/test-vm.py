#!/usr/bin/env python3
"""Runs in the machine of `test-release.sh update`: two virtual machines that
run while the panel is updated, one with a network and one without.

  test-vm.py before|after PASSWORD

`before` makes them with the old version, takes a snapshot with their RAM and
leaves them running. `after` looks at them with the new version, switches them
off and on, goes back to that snapshot and removes them.
"""
import http.cookiejar, json, os, socket, ssl, subprocess, sys, time, urllib.error, urllib.request

step, password = sys.argv[1:]
NOTES = "/root/vm.json"
trust = ssl.create_default_context()
trust.check_hostname, trust.verify_mode = False, ssl.CERT_NONE
browser = urllib.request.build_opener(urllib.request.HTTPSHandler(context=trust), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))


def ok(what): print("ok    " + what, flush=True)
def fail(what): sys.exit("FAIL  " + what)
def check(right, what): ok(what) if right else fail(what)


def call(method, path, body=None):
    request = urllib.request.Request("https://127.0.0.1:8006/api/v1" + path, None if body is None else json.dumps(body).encode(), {"content-type": "application/json"}, method=method)
    try:
        with browser.open(request, timeout=300) as answer: status, text = answer.status, answer.read()
    except urllib.error.HTTPError as answer: status, text = answer.code, answer.read()
    try: answer = json.loads(text)
    except ValueError: answer = text
    return status, answer["data"] if isinstance(answer, dict) and "data" in answer else answer


def does(what, method, path, body=None):
    status, answer = call(method, path, body)
    if status >= 300: fail(f"{what}: {status} {answer}")
    ok(what)
    return answer


def until(seconds, what, test):
    end = time.monotonic() + seconds
    while True:
        try: found = test()
        except (OSError, ValueError, KeyError, IndexError): found = None
        if found: break
        if time.monotonic() > end: fail(what)
        time.sleep(1)
    ok(what)
    return found


def qemu(vm, command, **arguments):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(10)
        s.connect(f"/run/timely/vm-{vm}.qmp")
        lines = s.makefile("rw")
        lines.readline()
        for request in ({"execute": "qmp_capabilities"}, {"execute": command, "arguments": arguments}):
            lines.write(json.dumps(request) + "\n")
            lines.flush()
            while "return" not in (answer := json.loads(lines.readline())) and "error" not in answer: pass
        return answer["return"]


# The first sector of its disk: it writes the clock of the BIOS to its memory
# once, reads the disk from then on, and never stops.
BOOTS = bytes.fromhex("31c08ed8" "66a16c04" "66a30006" "be187c" "b442b280cd13" "ebf8" "00" "1000400000000010" + "00" * 8).ljust(510, b"\0") + b"\x55\xaa"
def started(vm): return int(qemu(vm, "human-monitor-command", **{"command-line": "xp /1wx 0x600"}).split()[-1], 16)
def pid(vm): return int(open(f"/run/timely/vm-{vm}.pid").read())
# A process that ends has no command line any more, but may still hold its disk.
def alive(process): return os.path.exists(f"/proc/{process}")
def shown(vm): return next(v for v in call("GET", "/vms")[1] if v["id"] == vm)["status"]


def before(name, network):
    does(f"{name} is made", "POST", "/vms", {"name": name, "cores": 1, "memory_mb": 128, "disk_gb": 1, "net_mode": network})
    vm = next(v for v in call("GET", "/vms")[1] if v["name"] == name)["id"]
    with open("/root/boots", "wb") as f: f.write(BOOTS)
    subprocess.run(["qemu-io", "-f", "qcow2", "-c", "write -s /root/boots 0 512", f"/var/lib/timely/images/vm-{vm}.qcow2"], check=True, stdout=subprocess.DEVNULL)
    does("it starts", "POST", f"/vms/{vm}/start", {})
    clock = until(120, "its system runs", lambda: started(vm))
    status, answer = call("POST", f"/vms/{vm}/snapshots", {"name": "ram", "include_ram": True})
    snapshot = status < 300
    if snapshot: ok("a snapshot with its RAM is taken")
    else: print(f"skip  this version takes no snapshot with RAM: {status} {answer}")
    check(started(vm) == clock, "it still runs")
    return {"name": name, "vm": vm, "pid": pid(vm), "clock": clock, "snapshot": snapshot}


def after(name, vm, pid_before, clock, snapshot):
    check(pid(vm) == pid_before and alive(pid_before), f"{name} is the same process as before the update")
    check(started(vm) == clock, "its system did not start again")
    until(30, "the panel says that it runs", lambda: shown(vm) == "running")
    does("it is switched off", "POST", f"/vms/{vm}/stop", {})
    until(60, "it is off", lambda: not alive(pid_before) and shown(vm) == "stopped")
    does("it is switched on", "POST", f"/vms/{vm}/start", {})
    until(120, "its system starts from the beginning", lambda: started(vm) not in (0, clock))
    check(pid(vm) != pid_before and shown(vm) == "running", "the panel says that it runs again")
    if snapshot:
        does("the snapshot of the old version is brought back", "POST", f"/vms/{vm}/snapshots/ram/rollback", {})
        until(30, "its RAM is the one from before the update", lambda: started(vm) == clock)
        check(alive(pid(vm)) and shown(vm) == "running" and qemu(vm, "query-status")["status"] == "running", "it runs on from there")
    last = pid(vm)
    does("it is removed", "DELETE", f"/vms/{vm}?confirm={vm}&force=1")
    until(60, "nothing of it is left", lambda: not alive(last) and not os.path.exists(f"/var/lib/timely/images/vm-{vm}.qcow2"))


does("root signs in", "POST", "/auth/login", {"username": "root", "password": password, "realm": "pam"})
if step == "before":
    # What QEMU gives a VM without a network was another thing up to 1.4.0.
    guests = [before("connected", "nat"), before("alone", "none")]
    with open(NOTES, "w") as f: json.dump(guests, f)
else:
    with open(NOTES) as f: guests = json.load(f)
    for old in guests: after(old["name"], old["vm"], old["pid"], old["clock"], old["snapshot"])
    os.remove(NOTES)
