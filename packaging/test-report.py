#!/usr/bin/env python3
"""The report for finding problems has what somebody needs, and no secret of this host.

Runs as root in the machine: test-report.py PASSWORD. Puts a marker of its own into
every place for a secret that the panel has, and looks for each of them, and for the
secrets that the host made itself, in both kinds of the report."""
import atexit, base64, io, json, os, re, shlex, ssl, subprocess, sys, tarfile, time, urllib.error, urllib.parse, urllib.request

password, cookie = sys.argv[1], ""


def ok(what): print("ok    " + what, flush=True)
def fail(what): sys.exit("FAIL  " + what)
def check(right, what): ok(what) if right else fail(what)


def call(method, path, body=None, cookies=None):
    global cookie
    request = urllib.request.Request("https://127.0.0.1:8006/api/v1" + path, method=method, headers={"content-type": "application/json", "cookie": cookie if cookies is None else cookies}, data=None if body is None else json.dumps(body).encode())
    try:
        with urllib.request.urlopen(request, timeout=300, context=ssl._create_unverified_context()) as r:  # its own certificate, on this machine
            if path == "/auth/login" and cookies is None:
                cookie = r.headers["set-cookie"].split(";")[0]
            raw = r.read()
            return r.status, raw if raw[:2] == b"\x1f\x8b" else json.loads(raw or b"null"), r.headers
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace"), e.headers


marks, missed = {}, []
def mark(place, form="Zq{}x7Kp"):
    marks[place] = form.format(re.sub("[^a-z]", "", place))
    return marks[place]
def put(place, method, path, body):
    """A place that this host cannot have, e.g. without the program for it, is said and left out."""
    status, answer, _ = call(method, path, body)
    if status >= 300:
        missed.append(f"{place}: {status} {str(answer)[:120]}")


check(call("POST", "/auth/login", {"username": "root", "password": password})[0] == 200, "signing in")
# A storage that cannot be reached tells its address and its login in an error.
put("storage", "POST", "/storage/pools", {"id": "nas-x", "kind": "cifs", "target": "//192.0.2.99/share", "username": "someone", "password": mark("storage")})
put("notifications", "PUT", "/notifications", {"webhook_url": f"https://hooks.example.com/services/{mark('webhook')}/{mark('webhookend', 'plain{}')}", "gotify_url": "https://push.example.com", "gotify_token": mark("gotify"), "smtp_host": "192.0.2.25", "smtp_port": 25, "smtp_user": "me@firma.example", "smtp_pass": mark("smtp", "word with {} spaces"), "smtp_to": "you@firma.example"})
call("POST", "/notifications/test", {})
put("remote backup", "PUT", "/backups/remote-config", {"kind": "s3", "endpoint": "https://s3.example.com", "bucket_or_path": "b", "access_key": mark("accesskey"), "secret_key": mark("secretkey"), "encryption_key": mark("encryption", "long enough {} phrase")})
put("acme", "PUT", "/acme", {"domain": "panel.firma.example", "email": "admin@firma.example", "enabled": False, "challenge_type": "dns-01", "dns_provider": "cloudflare", "dns_api_token": mark("dns")})
put("realm", "POST", "/realms", {"name": "sso", "kind": "oidc", "endpoint": "https://id.firma.example", "base_dn_or_client": "panel", "client_secret": mark("realm")})
put("esxi", "POST", "/esxi/sources", {"name": "old", "host": "192.0.2.50", "username": "root", "password": mark("esxi")})
put("metrics", "PUT", "/metrics/config", {"kind": "influxdb", "url": "http://192.0.2.60:8086", "org": "o", "bucket": "b", "token": mark("metrics")})
put("user", "POST", "/users", {"username": "anna-lengkap", "password": mark("user", "Anna {} 1x!"), "role": "PVEAuditor"})
put("notes", "PUT", "/notes", {"key": "datacenter", "text": f"door code {mark('notes')}"})
put("smb user", "POST", "/smb/users", {"username": "annashare", "password": mark("smb")})
status, token, _ = call("POST", "/tokens", {"token_name": "for-test", "role": "PVEAuditor"})
if status < 300:
    made = json.dumps(token)
    marks["token"] = max(re.findall(r"[A-Za-z0-9-]{20,}", made), key=len)
# Any bridge: a host that had its network already has no vmbr1.
bridge = subprocess.run(["ip", "-br", "link", "show", "type", "bridge"], capture_output=True, text=True).stdout.split()[0]
status, vm, _ = call("POST", "/vms", {"name": "kasir-toko", "sockets": 1, "cores": 1, "memory_mb": 256, "disk_gb": 1, "storage": "local", "bridge": bridge})
check(status < 300, f"a VM {'' if status < 300 else vm}")
number = next(v for v in call("GET", "/vms")[1]["data"] if v["name"] == "kasir-toko")["id"]
put("cloud-init", "POST", f"/vms/{number}/cloudinit", {"user": "anna-lengkap", "password": mark("cloudinit"), "ssh_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMARKEDKEYOFANNA anna@rumah", "custom_user_data": f"#cloud-config\nruncmd: [echo {mark('userdata')}]"})
marks["ssh key"] = "AAAAC3NzaC1lZDI1NTE5AAAAIMARKEDKEYOFANNA"
for ct in [c["name"] for c in call("GET", "/containers")[1]["data"]][:1]:
    put("environment", "PUT", f"/containers/{ct}", {"env_vars": [f"SHOP_DB={mark('environment', 'only{}letters')}"]})
# What the host made itself.
for file in ("/etc/timely/users.json", "/etc/timely/tokens.json", "/etc/timely/sessions.json", "/var/lib/timely/cluster.json", "/etc/timely/ha-watchdog.json"):
    if os.path.exists(file):
        def walk(v, key=""):
            if isinstance(v, dict): [walk(x, k) for k, x in v.items()]
            elif isinstance(v, list): [walk(x, key) for x in v]
            elif isinstance(v, str) and len(v) >= 16 and re.search("hash|token|secret|pass|id$|key|csrf", key): marks[f"{file}: {key} {v[:4]}"] = v
        walk(json.load(open(file)))
for i, line in enumerate(l.strip() for l in open("/etc/timely/tls/key.pem") if not l.startswith("-")):
    if len(line) > 20: marks[f"key of the certificate, line {i}"] = line
marks["cookie"], marks["password of root"] = cookie.split("=", 1)[1], password


def add(file, text):
    """More lines for a file of the host, which is as before at the end."""
    there = os.path.exists(file)
    before = open(file, "rb").read() if there else None
    os.makedirs(os.path.dirname(file), exist_ok=True)
    with open(file, "ab") as f:
        f.write(("\n" + text).encode())
    atexit.register(lambda: open(file, "wb").write(before) if there else os.remove(file))


# Files with a word, a gap and a password, as people choose them: short, and with what
# others write in another way. Nothing starts these interfaces.
odd = {"umlaut": "süße{}", "quote": 'ab"{}', "gap": "my own {}", "short": "{}"}
wifi = {n: mark(f"wifi {n}", form.format("rahasia" + str(i))) for i, (n, form) in enumerate(odd.items())}
frr = {n: mark(f"frr {n}", form.format("sandi" + str(i))) for i, (n, form) in enumerate(odd.items())}
mark("frr as short as a word", "k9zq")
mark("wifi in a command", "hunter22")
mark("comment", "dahulu77")
for file in ("/etc/network/interfaces", "/etc/network/interfaces.new", "/etc/network/interfaces.d/marked"):
    if file.endswith("marked") or os.path.exists(file):
        add(file, f"""# once it was {marks['comment']}
iface wtest0 inet manual
    wpa-ssid testwifi
    wpa-psk {wifi['umlaut']}
    wpa-password {wifi['quote']}
    wpa-passphrase {wifi['gap']}
    wireless-key {wifi['short']}
    pre-up iw dev wtest0 connect x \\
        key 0:{marks['wifi in a command']}
    mtu 1400
""")
add("/etc/timely/frr.conf", f"""router bgp 65001
 neighbor 192.0.2.1 password {frr['umlaut']}
 neighbor 192.0.2.2 password {frr['quote']}
 neighbor 192.0.2.3 password {frr['gap']}
 neighbor 192.0.2.4 password {marks['frr as short as a word']}
 key-string {frr['short']}
""")

# What is saved here, in a log and without a word that says what it is, as it is and as
# JSON, links and shells have it. And what only the log knows, where a word says it.
# Every line has a word of its own, which has to be there: or nothing was tried.
lines = []
for secret in [*wifi.values(), *frr.values(), marks["frr as short as a word"], marks["wifi in a command"]]:
    lines += [f"got {form} here" for form in dict.fromkeys((secret, json.dumps(secret), json.dumps(secret, ensure_ascii=False), urllib.parse.quote(secret), urllib.parse.quote_plus(secret), shlex.quote(secret), base64.b64encode(secret.encode()).decode()))]
only = iter(range(100))
def new(form="{}"): return mark(f"log {next(only)}", form.format(f"rhs{len(marks)}"))
lines += [f"mount -o username=a,password={new()},vers=3", f"the password {new()} was given", f"wpa-psk {new('süß{}')}", f'password "{new("my own {}")}" was given', json.dumps({"user": "a", "password": new('my "own" {}')}), f"password: {new('my own {}')}", f"passphrase = {new('my own {}')}", f"secret {new()}", f"iw connect x key 0:{new()}", f"neighbor 192.0.2.9 password {new()}"]
with open("/dev/kmsg", "wb", buffering=0) as kernel:
    for i, line in enumerate(lines):
        kernel.write(f"<4>line-{i}-of-the-test: {line}".encode())
        time.sleep(0.02)  # it takes only some at once from a program
clear = ["password incorrect for anna", "the password is wrong", "password changed"]
with open("/dev/kmsg", "wb", buffering=0) as kernel:
    # The last one is only there when another one follows.
    for line in [*clear, "end"]: kernel.write(f"<4>clear-of-the-test: {line}\n".encode())
time.sleep(2)


def files(raw):
    with tarfile.open(fileobj=io.BytesIO(raw)) as t:
        return {m.name.split("/", 1)[1]: t.extractfile(m).read().decode() for m in t if m.isfile()}


for hide in ("", "?hide=1"):
    kind = "without names" if hide else "with names"
    status, raw, headers = call("GET", "/node/report" + hide)
    check(status == 200 and "attachment" in headers["content-disposition"] and headers["cache-control"] == "no-store", f"a report {kind}, {len(raw) >> 10} KB")
    report = files(raw)
    everything = "\n".join(f"{n}\n{t}" for n, t in report.items())
    for place, secret in marks.items():
        for form in {secret, base64.b64encode(secret.encode()).decode().rstrip("="), urllib.parse.quote(secret), urllib.parse.quote_plus(secret), json.dumps(secret)[1:-1], json.dumps(secret, ensure_ascii=False)[1:-1]}:
            if form in everything:
                at = next(l for l in everything.split("\n") if form in l)
                fail(f"the secret of '{place}' is in it: {at.replace(form, '<HERE>')[:200]}")
    ok(f"none of {len(marks)} secrets")
    for file, word in {"summary.txt": "TimelyVE", "services.txt": "timely-daemon", "log-timelyve.txt": "timely-proxy", "network.txt": bridge, "firewall.txt": "chain", "guests.json": f'"vm":{number}', "storage.txt": "local", "tasks.txt": "vm-create", "audit.txt": "login", "cluster.txt": "no cluster"}.items():
        if word not in report[file]: fail(f"{file} says nothing of {word}: {report[file][:600]}")
    kernel = report["log-kernel.txt"]
    lost = [line for i, line in enumerate(lines) if f"line-{i}-of-the-test" not in kernel] + [line for line in clear if line.replace(" anna", "") not in kernel]
    if lost: fail(f"not in the log of the kernel: {lost[:5]}")
    for file in ("log-timelyve.txt", "firewall.txt"):
        if re.search(r"(DHCP and DNS for guests on|DHCP for guests on|iifname) [{ \"]*\*\*\*", report[file]): fail(f"{file}: names of bridges are hidden")
    network = report["network.txt"]
    for known in ("iface wtest0 inet manual", "wpa-psk ***", "wireless-key ***", "pre-up ***", "mtu 1400"):
        if known not in network: fail(f"network.txt says nothing of {known}")
    ok("and what somebody needs is there")
    names = ["kasir-toko", "anna-lengkap", "annashare", "firma.example", "192.0.2.99", "192.0.2.25", os.uname().nodename] + subprocess.run("ip -o address show scope global | sed 's/.*inet6* \\([^/ ]*\\).*/\\1/'; cat /sys/class/net/*/address | grep -v 00:00:00:00:00:00", shell=True, capture_output=True, text=True).stdout.split()
    # As a word: a host that is called ubuntu is not meant by the version 1ubuntu5.
    left = [n for n in names if n != "localhost" and re.search(rf"(?<![A-Za-z0-9]){re.escape(n)}(?![A-Za-z0-9])", everything)]
    check(left == [] if hide else "kasir-toko" in left, "no name and no address" if hide else "with the names of guests") if hide == "" or not left else fail(f"still in it: {left}")

check(not [f for f in os.listdir("/var/tmp") if f.startswith("timely-report")], "nothing of it stays on the host")
said = subprocess.run(["timely", "report", "/root/r.tar.gz"], capture_output=True, text=True)
check(said.returncode == 0 and os.stat("/root/r.tar.gz").st_mode & 0o777 == 0o600 and "summary.txt" in files(open("/root/r.tar.gz", "rb").read()), "the same from the command line, for root only")
check(subprocess.run(["timely", "report", "/root/r.tar.gz"], capture_output=True).returncode != 0, "which replaces no file")
os.remove("/root/r.tar.gz")
other = call("POST", "/auth/login", {"username": "anna-lengkap", "password": marks.get("user", "")}, "")
if other[0] == 200:
    check(call("GET", "/node/report", cookies=other[2]["set-cookie"].split(";")[0])[0] == 403, "only an administrator gets it")
call("DELETE", f"/vms/{number}")
after = "\n".join(files(call("GET", "/node/report?hide=1")[1]).values())
check("kasir-toko" not in after and "annashare" not in after, "names of what is gone are not in it either")
for m in missed: print("      not tried: " + m)
print("all of it")
