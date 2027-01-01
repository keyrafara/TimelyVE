#!/usr/bin/env python3
"""Changes of the host network that undo themselves, in a machine that gets cut off.

Runs outside of the machine, whose network is a bridge in /etc/network/interfaces:
WEB_PORT and SSH_PORT lead to it, KEY is the SSH key of its root, PASSWORD the one for
the panel, and QMP the socket that switches it off as a power failure does."""
import json, os, re, socket, ssl, subprocess, sys, time, urllib.request
from http.client import HTTPException

WEB, SSH, KEY, PASSWORD, QMP = (os.environ[n] for n in ("WEB_PORT", "SSH_PORT", "KEY", "PASSWORD", "QMP"))
FILE, STAGED = "/etc/network/interfaces", "/etc/network/interfaces.new"
cookie = ""


def ok(what): print("ok    " + what, flush=True)
def fail(what): sys.exit("FAIL  " + what)
def check(right, what): ok(what) if right else fail(what)


def call(method, path, body=None, seconds=40):
    """Status and answer; status 0 when nobody answers."""
    global cookie
    request = urllib.request.Request(f"https://127.0.0.1:{WEB}/api/v1{path}", method=method, headers={"content-type": "application/json", "cookie": cookie}, data=None if body is None else json.dumps(body).encode())
    context = ssl._create_unverified_context()  # its own certificate, on this computer
    try:
        with urllib.request.urlopen(request, timeout=seconds, context=context) as r:
            if r.headers.get("set-cookie"):
                cookie = r.headers["set-cookie"].split(";")[0]
            return r.status, json.loads(r.read() or "null")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or "null")
    except (OSError, HTTPException):
        return 0, None


def on(command, seconds=60):
    return subprocess.run(["ssh", "-q", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "ConnectTimeout=5", "-i", KEY, "-p", SSH, "root@127.0.0.1", command], capture_output=True, text=True, timeout=seconds).stdout.strip()


def until(seconds, what, test, pause=1):
    end = time.time() + seconds
    while not test():
        if time.time() > end:
            fail(what)
        time.sleep(pause)
    ok(what)


def waiting(): return (call("GET", "/network/waiting", seconds=4)[1] or {}).get("waiting")
def ended(): return (call("GET", "/network/waiting", seconds=4)[1] or {}).get("ended") or {}
def there(): return call("GET", "/health", seconds=4)[0] == 200
def config(): return on(f"cat {FILE}")
def sign_in(): return call("POST", "/auth/login", {"username": "root", "password": PASSWORD}, 20)[0] == 200


def stage(change):
    """What somebody prepared on the page of the network."""
    text = change(config())
    subprocess.run(["ssh", "-q", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-i", KEY, "-p", SSH, "root@127.0.0.1", f"cat > {STAGED}"], input=text + "\n", text=True, check=True, timeout=60)
    return text


def unreachable(text): return text.replace("address 10.0.2.15/24", "address 10.9.9.9/24").replace("gateway 10.0.2.2", "gateway 10.9.9.1")
def one_more(name): return lambda text: text + f"\n\nauto {name}\niface {name} inet static\n    address 10.77.{name[4:]}.1/24\n    bridge-ports none\n    bridge-stp off\n    bridge-fd 0"


def power_cut():
    s = socket.socket(socket.AF_UNIX)
    s.connect(QMP)
    f = s.makefile("rw")
    f.readline()
    for command in ("qmp_capabilities", "system_reset"):
        f.write(json.dumps({"execute": command}) + "\n")
        f.flush()
        f.readline()
    s.close()


until(120, "signing in", sign_in, 3)
# A guest, as far as the network of the host is concerned.
on("ip tuntap add tap900i0 mode tap; ip link set tap900i0 up master vmbr0")
guest = lambda: "master vmbr0" in on("bridge link show dev tap900i0")
before = config()
check("10.0.2.15" in before and guest(), "the network is a bridge with a guest on it")

# --- what is refused
check(call("POST", "/network/apply", {"undo_after": 29})[0] == 400 and call("POST", "/network/apply", {"undo_after": 601})[0] == 400, "the time has limits")
check(call("POST", "/network/confirm", {"id": "x"})[0] == 409, "nothing to confirm")

# --- a change that is right
stage(one_more("vmbr7"))
check(call("GET", "/network")[1]["moves"] == [], "no address of the host goes")
status, answer = call("POST", "/network/apply", {"undo_after": 120}, 90)
check(status == 200 and answer["waiting"]["left"] > 100, "the change is made and waits")
check("vmbr7" in on("ip -br link") and guest(), "the new bridge is there, and the guest is where it was")
check(call("POST", "/network/apply", {"undo_after": 60})[0] == 400 and call("POST", "/network/apply")[0] == 400, "no second change meanwhile")
local = lambda more, at="127.0.0.1": on(f"curl -sk -o /dev/null -w '%{{http_code}}' -b '{cookie}' {more} -H 'content-type: application/json' -d '{{\"id\":\"{answer['waiting']['id']}\"}}' https://{at}:8006/api/v1/network/confirm")
check(local("") == "409" and waiting(), "a confirmation from the host itself does not count")
check({local("", a) for a in on("hostname -I").split() for a in [f"[{a}]" if ":" in a else a]} == {"409"} and waiting(), "nor one at its own address")
check(local("-H 'X-Timely-Behind: me'") == "409" and waiting(), "also when it says that it does")
check(call("POST", "/network/confirm", {"id": "another"})[0] == 409, "nor one for another change")
check(call("POST", "/network/confirm", {"id": answer["waiting"]["id"]})[0] == 200 and not waiting(), "confirmed over the network")
check(ended()["outcome"] == "confirmed" and "vmbr7" in config(), "and it stays")

# --- behind a proxy on the same host, and at its console
stage(one_more("vmbr8"))
answer = call("POST", "/network/apply", {"undo_after": 120}, 90)[1]
check(local("-H 'X-Forwarded-For: 192.0.2.1'") == "200", "confirmed through a proxy on the host")
stage(one_more("vmbr9"))
call("POST", "/network/apply", {"undo_after": 120}, 90)
check("kept" in on("timely network keep") and not waiting() and "vmbr9" in config(), "confirmed at the console")

# --- undone at once
was = config()
stage(one_more("vmbr10"))
call("POST", "/network/apply", {"undo_after": 300}, 90)
check("vmbr10" in on("ip -br link") and call("POST", "/network/undo")[0] == 200, "undone by hand")
until(90, "the configuration from before is back", lambda: waiting() is None and ended().get("outcome") == "undone" and config() == was)
check("vmbr10" not in on("ip -br link") and "vmbr10" in on(f"cat {STAGED}"), "the bridge is gone, and the change is kept to be corrected")

# --- without a time: as in the versions before
call("POST", "/network/revert")
stage(one_more("vmbr11"))
check(call("POST", "/network/apply")[1]["waiting"] is None and "vmbr11" in config(), "without a time the change stays at once")

# --- cut off
was = config()
stage(unreachable)
check(call("GET", "/network")[1]["moves"] == [{"name": "vmbr0", "from": ["10.0.2.15"], "to": ["10.9.9.9"], "asks": False}], "says which address the host gets")
begin = time.time()
call("POST", "/network/apply", {"undo_after": 30}, 10)
until(60, "nobody reaches the host any more", lambda: not there(), 0.5)
# Something else is prepared meanwhile: that is not what comes back.
until(150, "the host is back by itself", there)
took = time.time() - begin
check(took > 25, f"after {took:.0f} seconds, and not before its time")
until(60, "with the configuration from before", lambda: waiting() is None and config() == was and ended().get("outcome") == "undone")
check(guest(), "and the guest is on its bridge")
tasks = [(t["action"], t["status"]) for t in call("GET", "/tasks")[1]["data"]]
check(("network-undo", "error") in tasks and "network-undo" in on("timely audit"), "it is in the list of tasks and in the audit log")

# --- the panel is not there while it waits
call("POST", "/network/revert")
stage(unreachable)
on(f"systemd-run -q --on-active=4 systemctl kill -s KILL timely-daemon")
call("POST", "/network/apply", {"undo_after": 30}, 8)
until(60, "cut off, and the daemon was killed", lambda: not there(), 0.5)
until(180, "the host is back", there)
until(60, "with the configuration from before", lambda: waiting() is None and config() == was)
check(guest(), "and the guest is on its bridge")

# --- a bridge that is taken away, with a guest on it
call("POST", "/network/revert")
on("ip link set tap900i0 master vmbr7")
time.sleep(4)
stage(lambda text: re.sub(r"\n+auto vmbr7\n.*?(?=\n\n|$)", "", text, flags=re.S))
answer = call("POST", "/network/apply", {"undo_after": 60}, 90)[1]
check(answer["guests_without_network"], "says which guest has lost its bridge")
call("POST", "/network/undo")
until(90, "the bridge comes back", lambda: waiting() is None and "vmbr7" in config())
check("master vmbr7" in on("bridge link show dev tap900i0"), "with the guest on it")

# --- a power failure while it waits
call("POST", "/network/revert")
was = config()
stage(unreachable)
call("POST", "/network/apply", {"undo_after": 600}, 10)
until(60, "cut off for ten minutes", lambda: not there(), 0.5)
power_cut()
until(600, "after a power failure the host is reached again", there, 3)
until(60, "signing in", sign_in, 3)
check(config() == was and waiting() is None and "started again" in ended()["detail"], "with the configuration from before")
check("success" == on("systemctl show -p Result --value timely-network-before") and "taken back" in on("journalctl -b -u timely-network-before --no-pager") and "taken back" not in on("journalctl -b -u timely-network-undo --no-pager"), "which was there before the network started")
check("vmbr7" in on("ip -br link"), "and everything that was confirmed is there")
print("all of it", flush=True)
