#!/usr/bin/env python3
"""Runs in the machine of `test-release.sh update`, with the panel installed: two
resource pools, and for each an API token with a permission for that pool only.

  test-pool.py IMAGE PASSWORD ADDRESS CLOSED PORT

IMAGE is a container image on the storage "local", and PASSWORD that of root.
ADDRESS answers on port 25 as somebody on the internet, CLOSED as a computer in
the network of this host. PORT is forwarded to a container of the first pool,
which stays, so that it can be tried from outside. With NO_SSH, for a machine
where containers cannot install it, something else answers in place of SSH.
"""
import base64, http.cookiejar, json, os, socket, ssl, subprocess, sys, time, urllib.error, urllib.request

image, password, address, closed, port = sys.argv[1:]
trust = ssl.create_default_context()
trust.check_hostname, trust.verify_mode = False, ssl.CERT_NONE
https = urllib.request.HTTPSHandler(context=trust)
browser = urllib.request.build_opener(https, urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
program = urllib.request.build_opener(https)


def ok(what): print("ok    " + what, flush=True)
def fail(what): sys.exit("FAIL  " + what)
def check(right, what): ok(what) if right else fail(what)


def call(who, method, path, body=None):
    """The status and the answer. `who` is the header of a token, or None for root."""
    headers = {"content-type": "application/json"} | ({"authorization": who} if who else {})
    request = urllib.request.Request("https://127.0.0.1:8006/api/v1" + path, None if body is None else json.dumps(body).encode(), headers, method=method)
    try:
        with (program if who else browser).open(request, timeout=500) as answer: status, text = answer.status, answer.read()
    except urllib.error.HTTPError as answer: status, text = answer.code, answer.read()
    try: return status, json.loads(text)
    except ValueError: return status, text


def does(what, *request):
    status, answer = call(*request)
    if status >= 300: fail(f"{what}: {status} {answer}")
    if what: ok(what)
    return answer["data"] if isinstance(answer, dict) and "data" in answer else answer


def refuses(what, *request, by=(403,)):
    status, answer = call(*request)
    if status not in by: fail(f"{what}: {status} {answer}")


def until(seconds, what, test):
    end = time.monotonic() + seconds
    while True:
        try: found = test()
        except (OSError, subprocess.SubprocessError): found = None
        if found: break
        if time.monotonic() > end: fail(what)
        time.sleep(3)
    ok(what)
    return found


def token(name, pool):
    made = does("", None, "POST", "/tokens", {"token_name": name, "role": "PVEPoolAdmin", "own_permissions": True})
    does("", None, "POST", "/acls", {"user": f"root!{name}", "path": f"/pool/{pool}", "role": "PVEPoolAdmin"})
    return made["token_header"]


def container(name, **more):
    return {"name": name, "dist": "alpine", "release": "x", "local_template": image, "disk_gb": 1, "memory_mb": 128, "cores": 1, "password": "first pass:1"} | more


def runs(name): return subprocess.run(["lxc-info", "-n", name, "-sH"], capture_output=True, text=True).stdout.strip() == "RUNNING"
def inside(name, *command): return subprocess.run(["lxc-attach", "-n", name, "--", *command], capture_output=True, text=True, timeout=60)
def reaches(name, host, port): return inside(name, "nc", "-w", "4", "-z", host, str(port)).returncode == 0
def own_address(name): return next((a for a in subprocess.run(["lxc-info", "-n", name, "-iH"], capture_output=True, text=True).stdout.split() if a.startswith("10.")), None)


def websocket(path, then=None):
    """The status, and whether the other side says something. `then` is done while it is open."""
    with trust.wrap_socket(socket.create_connection(("127.0.0.1", 8006), 20)) as s:
        s.settimeout(20)
        key = base64.b64encode(os.urandom(16)).decode()
        s.sendall(f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:8006\r\nOrigin: https://elsewhere.example\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: binary\r\nSec-WebSocket-Key: {key}\r\n\r\n".encode())
        got = b""
        try:
            while b"\r\n\r\n" not in got or (b" 101 " in got.split(b"\r\n")[0] and not got.split(b"\r\n\r\n", 1)[1]):
                part = s.recv(4096)
                if not part: break
                got += part
        except TimeoutError: pass
        if then:
            then()
            # Closed by the other side, or this gives up.
            while part and part[0] != 0x88: part = s.recv(4096)
    return int(got.split()[1]), bool(got.partition(b"\r\n\r\n")[2])


does("", None, "POST", "/auth/login", {"username": "root", "password": password})
for pool in ("shop", "other"): does("", None, "POST", "/resource-pools", {"id": pool, "storage": ["local"], "limits": {"cores": 4, "memory_mb": 1024, "disk_gb": 6}})
shop, other = token("pool-shop", "shop"), token("pool-other", "other")
ok("two pools, each with a token")

# --- networks and containers
net = does("a private network", shop, "POST", "/resource-pools/shop/networks", {"comment": "web"})
net, gateway = net["name"], net["gateway"]
foreign = does("", other, "POST", "/resource-pools/other/networks", {})["name"]
does("a container", shop, "POST", "/containers", container("shop-web", bridge=net, onboot=True))
does("", shop, "POST", "/containers", container("shop-db", bridge=net, ip_cidr=gateway.rsplit(".", 1)[0] + ".200/24", gateway=gateway))
does("", other, "POST", "/containers", container("other-web", bridge=foreign))
for who, name in ((shop, "shop-web"), (shop, "shop-db"), (other, "other-web")):
    if not runs(name): does("", who, "POST", f"/containers/{name}/start", {})
pools = {p["id"]: p for p in does("", None, "GET", "/resource-pools")}
check(sorted(pools["shop"]["cts"]) == ["shop-db", "shop-web"] and pools["other"]["cts"] == ["other-web"], "each is in the pool of its token")
where = {name: until(240, f"{name} has an address", lambda: own_address(name)) for name in ("shop-web", "shop-db", "other-web")}
if os.environ.get("NO_SSH"):
    for name in ("shop-web", "other-web"): subprocess.Popen(["lxc-attach", "-n", name, "--", "nc", "-lk", "-p", "22", "-e", "echo", "SSH-2.0"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
until(600, "SSH answers inside", lambda: reaches("shop-web", "127.0.0.1", 22))
check(reaches("shop-db", where["shop-web"], 22), "guests of a private network reach each other")
check(reaches("shop-web", address, 25), "and the internet")
until(600, "the other one has SSH too", lambda: reaches("other-web", "127.0.0.1", 22))
check(not reaches("shop-web", where["other-web"], 22) and not reaches("other-web", where["shop-web"], 22), "but not those of another pool")
asks = [line for line in inside("shop-db", "cat", "/etc/resolv.conf").stdout.splitlines() if line.startswith("nameserver")]
check(where["shop-db"].endswith(".200") and asks == ["nameserver " + gateway] and reaches("shop-db", gateway, 53), "one with an address of its own asks the gateway for names")
check(not any(reaches("shop-web", *to) for to in ((closed, 25), (gateway, 22), (gateway, 8006), ("169.254.169.254", 80))), "nor the host, its network and what its cloud tells it")
with socket.create_connection(("169.254.169.254", 80), 5): ok("which are there")

# --- what the token sees and may not do
seen = [c["name"] for c in does("", shop, "GET", "/containers")]
check(sorted(seen) == ["shop-db", "shop-web"], "the token sees its containers only")
for path in ("config", "status", "snapshots"): refuses(f"{path} of another pool", shop, "GET", f"/containers/other-web/{path}")
for path, body in (("stop", {}), ("destroy", {}), ("backup", {}), ("clone", {"name": "taken"}), ("snapshots", {"name": "x"}), ("login", {"password": "second pass:2"}), ("console-ticket", {}), ("resize", {"size_gb": 2})):
    refuses(f"{path} for another pool", shop, "POST", f"/containers/other-web/{path}", body)
refuses("a change for another pool", shop, "PUT", "/containers/other-web", {"cores": 1})
refuses("a container of the host", shop, "POST", "/containers/before/stop", {})
refuses("a port for another pool", shop, "POST", "/nat", {"ct": "other-web", "guest_port": 22})
refuses("a port to any address", shop, "POST", "/nat", {"guest_ip": where["other-web"], "guest_port": 22})
for more in ({"bridge": foreign}, {"net_mode": "nat"}, {"bridge": net, "pool": "other"}): refuses(f"a container with {more}", shop, "POST", "/containers", container("shop-no", **more), by=(400, 403))
for method, path, body in (("GET", "/users", None), ("GET", "/audit", None), ("POST", "/users", {"username": "x", "password": "second pass:2", "role": "PVEAdmin"}), ("POST", "/acls", {"user": "root!pool-shop", "path": "/", "role": "PVEAdmin"}),
                           ("POST", "/resource-pools", {"id": "shop", "limits": {}}), ("POST", "/node/power/reboot", {}), ("GET", "/resource-pools/other", None), ("GET", "/resource-pools/other/networks", None)):
    status, answer = call(shop, method, path, body)
    if status != 403 and not (path == "/users" and method == "GET" and "other" not in str(answer)): fail(f"{method} {path}: {status} {answer}")
check(runs("other-web") and runs("before") and "shop-no" not in str(does("", None, "GET", "/resource-pools")), "everything else is refused, and nothing happened there")

# --- limits
status, answer = call(shop, "POST", "/containers", container("shop-big", bridge=net, cores=3))
check(status == 400 and "limit" in str(answer), "no more than the limits of the pool")
left = does("", shop, "GET", "/resource-pools/shop")
check("lxc.cgroup2.memory.swap.max = 0M" in open("/var/lib/lxc/shop-web/config").read(), "no swap beside the limit for RAM")
check(left["remaining"] == {"cores": 2, "memory_mb": 768, "disk_gb": 4} and left["storage_space"][0]["free_bytes"] > 0, "what is left, and the free space")

# --- login, ports, consoles
ssh_key = open("/root/ct.pub").read().strip()
does("", shop, "POST", "/containers/shop-web/login", {"password": "second pass:2", "ssh_keys": [ssh_key]})
check(inside("shop-web", "cat", "/root/.ssh/authorized_keys").stdout.strip() == ssh_key, "another password and SSH key")
rule = does("", shop, "POST", "/nat", {"ct": "shop-web", "guest_port": 22, "public_port": int(port)})
check(rule["guest_ip"] == where["shop-web"], "a public port goes to its container")
check(str(rule["id"]) not in str(does("", other, "GET", "/nat")), "the other token does not see it")
shell = does("", shop, "POST", "/containers/shop-web/console-ticket")["shell"]
check(websocket(shell) == (101, True) and websocket(shell)[0] == 401, "a ticket opens the terminal once")
brief = token("pool-brief", "shop")
shell = does("", brief, "POST", "/containers/shop-web/console-ticket")["shell"]
websocket(shell, lambda: does("", None, "DELETE", "/tokens/root!pool-brief"))
ok("a terminal ends with the token that asked for it")
vm = does("a VM", shop, "POST", "/vms", {"name": "shop-vm", "cores": 1, "memory_mb": 256, "disk_gb": 1, "bridge": net})
vm = vm.get("id") or vm["config"]["id"]
does("", shop, "POST", f"/vms/{vm}/start", {})
def screen(): return websocket(does("", shop, "POST", f"/vms/{vm}/console-ticket")["vnc"]) == (101, True)
until(120, "a ticket opens the screen of a VM", screen)
refuses("a VM of another pool", other, "POST", f"/vms/{vm}/stop", {})
does("the VM is removed", shop, "DELETE", f"/vms/{vm}?confirm=1&force=1")

# --- backups and schedules
does("", shop, "POST", "/containers/shop-db/backup")
def saved(): return next((b["name"] for b in does("", shop, "GET", "/backups") if "shop-db" in b["name"] and b.get("sha256")), None)
backup = until(300, "a backup", saved)
check(backup not in str(does("", other, "GET", "/backups")), "the other token does not see it")
refuses("restore of a backup of another pool", other, "POST", f"/backups/{backup}/restore", {"target_name": "taken"})
refuses("removal of a backup of another pool", other, "DELETE", f"/backups/{backup}")
does("", shop, "POST", f"/backups/{backup}/restore", {"target_name": "shop-back"})
check("shop-back" in does("", shop, "GET", "/resource-pools/shop")["cts"], "it is restored into the pool")
plan = does("a schedule", shop, "POST", "/schedules", {"target_type": "ct", "ct_name": "shop-db", "interval_hours": 24})["id"]
refuses("a schedule for another pool", shop, "POST", "/schedules", {"target_type": "ct", "ct_name": "other-web", "interval_hours": 24})
refuses("a schedule of another pool", other, "DELETE", f"/schedules/{plan}")
does("", shop, "DELETE", f"/schedules/{plan}")
does("", shop, "DELETE", f"/backups/{backup}")
for name in ("shop-back", "shop-db"):
    if runs(name): does("", shop, "POST", f"/containers/{name}/stop", {})
    does("", shop, "POST", f"/containers/{name}/destroy", {})
check(does("", shop, "GET", "/resource-pools/shop")["cts"] == ["shop-web"], "guests are removed, also from the pool")
