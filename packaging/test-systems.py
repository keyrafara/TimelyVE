#!/usr/bin/env python3
"""A container of each system, as it comes from images.linuxcontainers.org: root gets
in over SSH with its password soon after the first start, and after another one.

Runs as root in the machine: test-systems.py PASSWORD dist/release ..."""
import json, os, ssl, subprocess, sys, time, urllib.error, urllib.request

password, *images = sys.argv[1:]
WORD, cookie, bad = "Secret word:1", "", []


def call(method, path, body=None, seconds=1500):
    global cookie
    request = urllib.request.Request("https://127.0.0.1:8006/api/v1" + path, method=method, headers={"content-type": "application/json", "cookie": cookie}, data=None if body is None else json.dumps(body).encode())
    try:
        with urllib.request.urlopen(request, timeout=seconds, context=ssl._create_unverified_context()) as r:  # its own certificate, on this machine
            if r.headers.get("set-cookie"):
                cookie = r.headers["set-cookie"].split(";")[0]
            return r.status, json.loads(r.read() or "null")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or "null")


def run(*command, seconds=30, **more):
    try:
        return subprocess.run(command, capture_output=True, text=True, timeout=seconds, **more).stdout.strip()
    except subprocess.TimeoutExpired:
        return ""


def address(name):
    return next((a for a in run("lxc-info", "-n", name, "-iH").split() if "." in a), "")


def inside(name):
    """What the system calls itself, over SSH with the password of root."""
    at = address(name)
    return at and run("ssh", "-q", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "PubkeyAuthentication=no", "-o", "ConnectTimeout=5", f"root@{at}", ". /etc/os-release; echo $PRETTY_NAME", env={**os.environ, "SSH_ASKPASS": "/root/word", "SSH_ASKPASS_REQUIRE": "force"})


def wait(seconds, test):
    begin = time.time()
    while time.time() - begin < seconds:
        if got := test():
            return got, round(time.time() - begin)
        time.sleep(3)
    return None, seconds


def setup_left(name):
    return run("lxc-attach", "-n", name, "--", "sh", "-c", "grep -l timely-ssh-setup /etc/inittab; ls /etc/runit/runsvdir/default/timely-ssh-setup /etc/systemd/system-preset/00-timelyve.preset /etc/runlevels/default/timely-ssh-setup 2>/dev/null; pgrep -x timely-ssh-setu")


with open("/root/word", "w") as f:
    f.write(f"#!/bin/sh\necho '{WORD}'\n")
os.chmod("/root/word", 0o700)
if call("POST", "/auth/login", {"username": "root", "password": password})[0] != 200:
    sys.exit("FAIL  signing in")
for image in images:
    dist, release = image.split("/")
    name = (dist + release.replace(".", "-")).lower()[:20]
    status, answer = call("POST", "/containers", {"name": name, "dist": dist, "release": release, "disk_gb": 4, "memory_mb": 768, "cores": 2, "net_mode": "nat", "unprivileged": True, "nesting": True, "password": WORD})
    if status >= 300:
        print(f"FAIL  {image}: {answer}", flush=True)
        bad.append(image)
        continue
    if "RUNNING" not in run("lxc-info", "-n", name, "-sH"):
        call("POST", f"/containers/{name}/start", {})
    system, took = wait(420, lambda: inside(name))
    if system:
        # The package starts SSH before the setup is at its end.
        wait(120, lambda: not setup_left(name))
        call("POST", f"/containers/{name}/stop", {})
        wait(60, lambda: "STOPPED" in run("lxc-info", "-n", name, "-sH"))
        call("POST", f"/containers/{name}/start", {})
        again, later = wait(120, lambda: inside(name))
        left = setup_left(name)
        if again and not left:
            print(f"ok    {image}: {system}, SSH after {took} s, after another start {later} s", flush=True)
        else:
            system = None
            print(f"FAIL  {image}: after another start: {again}, what is left of the setup: {left}", flush=True)
    if not system:
        bad.append(image)
        print(f"FAIL  {image}: no SSH after {took} s, address {address(name) or 'none'}", flush=True)
        print(run("lxc-attach", "-n", name, "--", "sh", "-c", "cat /proc/1/comm; (journalctl -u timely-ssh-setup --no-pager || cat /var/log/timely-ssh-setup.log) 2>/dev/null | tail -25; systemctl is-enabled timely-ssh-setup; ls /usr/sbin/sshd /usr/bin/sshd; ip -br address; cat /etc/resolv.conf"), flush=True)
    call("POST", f"/containers/{name}/stop", {})
    call("POST", f"/containers/{name}/destroy", {})
    # The image is not needed any more, and the disk is small.
    run("rm", "-rf", f"/var/cache/lxc/download/{dist}/{release}")
print("all of them" if not bad else f"not: {', '.join(bad)}", flush=True)
sys.exit(bool(bad))
