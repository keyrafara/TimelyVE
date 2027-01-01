#!/usr/bin/env python3
"""Signs in to a panel with Chrome, as people do: with a password, a security
key, a code of an app and a recovery key, under every address the panel has.

  test-login.py names            the names that have to lead to this computer
  test-login.py before STATE     on the old version: makes users and keys
  test-login.py after STATE      on the new version: the same users come in
  test-login.py new STATE        with mail set up: a message for each device that
                                 is new to an account, and for no other
  test-login.py stay STATE       signs in on two devices, one of them to stay
  test-login.py stayed STATE     after a restart of the host: both are still
                                 signed in, and one signs out the other
  test-login.py asked STATE      with a password that was entered long ago: the
                                 terminal of the host asks for it again
  test-login.py form STATE       what is chosen in a form stays when the page is
                                 drawn again, and a saved form is empty

test-release.sh calls it around an update. The security key is the virtual one
of Chrome. WEB_PORT is the port of the panel here, PASSWORD the one of root.
"""
import base64, hashlib, hmac, json, os, ssl, struct, sys, time, urllib.error, urllib.request

PORT = os.environ.get("WEB_PORT", "18099")
PASSWORD = os.environ.get("PASSWORD", "")
USER_PASSWORD = "user pass 12345"
ORIGINS = {
    "IP": f"https://127.0.0.1:{PORT}",
    "domain": f"https://panel.timely.test:{PORT}",
    # Keeps the name, as Cloudflare, Caddy and most guides for nginx do.
    "proxy": "https://public.timely.test",
    # Tells the panel its inner address, as nginx does without a setting.
    "proxy without the name": "https://inner.timely.test",
}
NAMES = ["panel.timely.test", "public.timely.test", "inner.timely.test"]


def ok(what):
    print(f"ok    {what}", flush=True)


def fail(what):
    print(f"FAIL  {what}", flush=True)
    sys.exit(1)


def check(what, value):
    ok(what) if value else fail(what)


def app_code(secret):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    mac = hmac.new(key, struct.pack(">Q", int(time.time()) // 30), hashlib.sha1).digest()
    at = mac[-1] & 15
    return f"{(struct.unpack('>I', mac[at:at + 4])[0] & 0x7FFFFFFF) % 1000000:06d}"


class Visit:
    """A browser that was never here before, with a security key plugged in."""

    def __init__(self, browser, where, keys=(), signed_in=None, agent=None):
        self.where, self.origin = where, ORIGINS[where]
        self.context = browser.new_context(storage_state=signed_in, user_agent=agent)
        self.page = self.context.new_page()
        self.cdp = self.context.new_cdp_session(self.page)
        self.cdp.send("WebAuthn.enable")
        self.key = self.cdp.send("WebAuthn.addVirtualAuthenticator", {"options": {
            "protocol": "ctap2", "transport": "usb", "hasResidentKey": False,
            "hasUserVerification": True, "isUserVerified": True, "automaticPresenceSimulation": True,
        }})["authenticatorId"]
        for k in keys:
            self.cdp.send("WebAuthn.addCredential", {"authenticatorId": self.key, "credential": k})
        self.page.goto(self.origin + "/")
        if not signed_in:
            self.page.wait_for_selector("#login-form", state="visible")

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.context.close()

    def password(self, user, password, keep=False):
        self.page.fill("#login-user", user)
        self.page.fill("#login-pass", password)
        if keep:
            self.page.check("#login-keep")
        self.page.click("#login-submit-btn")

    def came_in(self, user):
        try:
            self.page.wait_for_selector("#app-shell", state="visible", timeout=20000)
        except Exception:
            return False
        return self.fetch("GET", "/auth/session")["body"].get("username") == user

    def refused(self, selector):
        """The message on the page. Nobody is signed in."""
        self.page.wait_for_selector(selector, state="visible", timeout=70000)
        if self.fetch("GET", "/auth/session")["body"].get("authed"):
            fail(f"{self.where}: signed in although it was refused")
        return self.page.inner_text(selector)

    def second(self, tab, code):
        self.page.wait_for_selector("#tfa-screen", state="visible")
        if self.page.is_enabled("#tfa-tab-webauthn"):
            # It is asked for first. Without a key for this address it ends with a message.
            self.page.wait_for_selector("#tfa-error", state="visible", timeout=70000)
        self.page.click(f"#tfa-tab-{tab}")
        self.page.fill(f"#tfa-{tab}-input", code)
        self.page.click("#tfa-submit-btn")

    def fetch(self, method, path, body=None):
        return self.page.evaluate("""async ([method, path, body]) => {
          const r = await fetch("/api/v1" + path, { method, headers: { "content-type": "application/json" }, body: body && JSON.stringify(body) });
          return { status: r.status, body: await r.json().catch(() => ({})) };
        }""", [method, path, body])

    def register(self, label):
        """As the button of the panel does it. Says "ok" or what went wrong."""
        return self.page.evaluate("""async (label) => {
          const bytes = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
          const text = (b) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\\+/g, "-").replace(/\\//g, "_").replace(/=+$/, "");
          const post = async (path, body) => {
            const r = await fetch("/api/v1/auth/webauthn/register/" + path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body || {}) });
            const j = await r.json(); if (!r.ok) throw new Error(j.error); return j;
          };
          try {
            const o = (await post("start")).data;
            const c = await navigator.credentials.create({ publicKey: { ...o, challenge: bytes(o.challenge), user: { ...o.user, id: bytes(o.user.id) } } });
            await post("finish", { label, challenge: o.challenge, clientDataJSON: text(c.response.clientDataJSON), attestationObject: text(c.response.attestationObject) });
            return "ok";
          } catch (e) { return e.name + ": " + e.message; }
        }""", label)

    def shows(self, selector, seconds=30):
        try:
            self.page.wait_for_selector(selector, state="visible", timeout=seconds * 1000)
            return True
        except Exception:
            return False

    def until(self, what, seconds=20):
        """Asked again and again. The page itself may not evaluate texts."""
        for _ in range(seconds * 4):
            if what():
                return True
            self.page.wait_for_timeout(250)
        return False

    def terminal(self):
        """Opens the one of the host, and counts what the panel connects."""
        self.sockets = []
        self.page.on("websocket", self.sockets.append)
        self.page.click('.pve-tree-pane [data-scope="node"]')
        self.page.click('.ctx-item[data-tab="shell"]')

    def connected(self):
        """The shell of the host answers."""
        return self.until(lambda: self.sockets and "root@" in self.page.inner_text("#shell-output-box"), 40)

    def answer(self, password):
        self.page.fill("#timely-dialog-input", password)
        self.page.click("#timely-dialog-ok")

    def keys(self):
        """What is on the key now, with its counter."""
        return self.cdp.send("WebAuthn.getCredentials", {"authenticatorId": self.key})["credentials"]


def root_everywhere(browser):
    for where in ORIGINS:
        with Visit(browser, where) as v:
            v.password("root", PASSWORD)
            check(f"{where}: root signs in with the password", v.came_in("root"))


def before(browser, state):
    root_everywhere(browser)
    with Visit(browser, "domain") as v:
        v.password("root", PASSWORD)
        v.came_in("root")
        for name, app in (("keys", False), ("both", True), ("fresh", False)):
            made = v.fetch("POST", "/users", {"username": name, "password": USER_PASSWORD, "role": "Administrator", "enable_totp": app})
            check(f"user {name}", made["status"] == 201)
            if app:
                state["secret"], state["recovery"] = made["body"]["totp_secret"], made["body"]["recovery_codes"]
    # Signed in under both names before the first key asks for itself.
    with Visit(browser, "domain") as a, Visit(browser, "proxy") as b:
        for v in (a, b):
            v.password("keys", USER_PASSWORD)
            check(f"{v.where}: a user signs in with the password", v.came_in("keys"))
        for v in (a, b):
            said = v.register(f"key for {v.where}")
            check(f"{v.where}: a security key is registered ({said})", said == "ok")
            state[v.where] = v.keys()
    with Visit(browser, "domain") as v:
        v.password("both", USER_PASSWORD)
        v.second("totp", app_code(state["secret"]))
        check("domain: a user signs in with the code of an app", v.came_in("both"))
        check("domain: and registers a security key", v.register("key") == "ok")
        state["both"] = v.keys()


def with_key(browser, where, user, keys, what):
    with Visit(browser, where, keys) as v:
        v.password(user, USER_PASSWORD)
        came = v.came_in(user)
        if not came:
            print("      " + (v.page.inner_text("#tfa-error") or "no message"), flush=True)
        check(f"{where}: {what}", came)
        return v.keys()


def answered_elsewhere(browser, keys):
    """A valid answer of the key, but the panel is asked under another name."""
    with Visit(browser, "domain", keys) as v:
        seen = []

        def instead(route):
            request = urllib.request.Request(f"https://127.0.0.1:{PORT}/api/v1/auth/tfa", route.request.post_data.encode(),
                                             {"content-type": "application/json", "host": "other.timely.test"})
            try:
                with urllib.request.urlopen(request, context=ssl._create_unverified_context()) as r:
                    seen.append((r.status, r.read().decode()))
            except urllib.error.HTTPError as e:
                seen.append((e.code, e.read().decode()))
            route.fulfill(status=seen[-1][0], content_type="application/json", body=seen[-1][1])

        v.page.route("**/api/v1/auth/tfa", instead)
        v.password("keys", USER_PASSWORD)
        said = v.refused("#tfa-error")
        check(f"a key counts only for the name it was asked under ({seen[0][0]}: {said})", seen[0][0] == 401 and "address" in said)
        return v.keys()


def after(browser, state):
    root_everywhere(browser)
    for where in ("IP", "domain"):
        with Visit(browser, where) as v:
            v.password("root", "wrong " + PASSWORD)
            check(f"{where}: a wrong password is refused ({v.refused('#login-error')})", True)

    for where in ("domain", "proxy"):
        state[where] = with_key(browser, where, "keys", state[where], "a key from before the update signs in")
        state[where] = with_key(browser, where, "keys", state[where], "and once more")
    state["domain"] = answered_elsewhere(browser, state["domain"])
    state["domain"] = with_key(browser, "domain", "keys", state["domain"], "and still signs in after that")

    # Browsers have no security keys for an IP address. The other ways stay open.
    with Visit(browser, "IP", state["domain"]) as v:
        v.password("keys", USER_PASSWORD)
        print(f"      IP: the key of the domain says: {v.refused('#tfa-error')}", flush=True)
    with Visit(browser, "IP", state["both"]) as v:
        v.password("both", USER_PASSWORD)
        v.second("totp", app_code(state["secret"]))
        check("IP: a user with a key signs in with the code of an app", v.came_in("both"))
    with Visit(browser, "proxy without the name") as v:
        v.password("both", USER_PASSWORD)
        v.second("recovery", state["recovery"][0])
        check("proxy without the name: and with a recovery key", v.came_in("both"))
    with_key(browser, "domain", "both", state["both"], "and with the key")

    with Visit(browser, "domain") as a, Visit(browser, "proxy") as b:
        for v in (a, b):
            v.password("fresh", USER_PASSWORD)
            check(f"{v.where}: a user without a key signs in", v.came_in("fresh"))
        fresh = {}
        for v in (a, b):
            said = v.register("new key")
            check(f"{v.where}: a key is registered in the new version ({said})", said == "ok")
            fresh[v.where] = v.keys()
    for where, keys in fresh.items():
        with_key(browser, where, "fresh", keys, "and signs in")


PHONE = "Mozilla/5.0 (iPhone; CPU iPhone OS 19_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/19.0 Mobile/15E148 Safari/604.1"
TABLET = "Mozilla/5.0 (Linux; Android 16; SM-X910) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36 Tablet"


def program_signs_in():
    """As a script does: with the password, and it keeps no cookie."""
    request = urllib.request.Request(ORIGINS["IP"] + "/api/v1/auth/login", json.dumps({"username": "root", "password": PASSWORD}).encode(),
                                     {"content-type": "application/json", "user-agent": "nightly-job/1"})
    with urllib.request.urlopen(request, context=ssl._create_unverified_context()) as r:
        return r.status == 200


def new(browser, state):
    with Visit(browser, "domain") as root:
        root.password("root", PASSWORD)
        root.came_in("root")

        def told():
            history = root.fetch("GET", "/notifications")["body"]["alert_status"]["history"]
            return [h for h in history if h["event"] == "new-device"]

        # The logins until now may still be on their way.
        root.page.wait_for_timeout(5000)
        start = len(told())

        def tells(count):
            came = root.until(lambda: len(told()) >= start + count, 30)
            root.page.wait_for_timeout(2000)
            return came and len(told()) == start + count

        with Visit(browser, "domain", agent=PHONE) as phone:
            phone.password("root", PASSWORD)
            phone.came_in("root")
            check("a new device is told of", tells(1))
            last = told()[0]
            check(f"by mail ({last['delivered']})", last["delivered"] == ["smtp"])
            check(f"with what it is ({last['message']})", "root signed in" in last["message"] and "Safari on iPhone" in last["message"])
            phone.fetch("POST", "/auth/logout")
            phone.page.reload()
            phone.page.wait_for_selector("#login-form", state="visible")
            phone.password("root", PASSWORD)
            phone.came_in("root")
            check("and not again when it comes back", tells(1))
        with Visit(browser, "domain", agent=TABLET) as tablet:
            tablet.password("both", USER_PASSWORD)
            tablet.page.wait_for_selector("#tfa-screen", state="visible")
            check("with a second factor nothing is told before it", tells(1))
            tablet.second("recovery", state["recovery"][1])
            check("and after it, it is", tablet.came_in("both") and tells(2))
        check("a program signs in five times", all(program_signs_in() for _ in range(5)))
        check("and is told of once", tells(3))


def stay(browser, state):
    state["devices"] = {}
    for name, keep in (("kept", True), ("normal", False)):
        with Visit(browser, "domain") as v:
            v.password("root", PASSWORD, keep)
            check(f"a {name} login", v.came_in("root"))
            cookie = next(c for c in v.context.cookies() if c["name"] == "TimelySession")
            days = (cookie["expires"] - time.time()) / 86400
            check(f"{name}: the browser keeps it {'after it is closed' if keep else 'until it is closed'}", days > 7 if keep else cookie["expires"] == -1)
            state["devices"][name] = v.context.storage_state()


def stayed(browser, state):
    devices = state["devices"]
    with Visit(browser, "domain", signed_in=devices["kept"]) as a, Visit(browser, "domain", signed_in=devices["normal"]) as b:
        check("a kept login is still signed in", a.came_in("root"))
        check("and so is a normal one", b.came_in("root"))
        b.terminal()
        check("the terminal of the host opens without a question", b.connected())
        a.page.click("#profile-btn")
        a.page.click("#open-devices-btn")
        check("the devices are listed", a.shows(".device .status-tag") and a.page.locator(".device").count() > 1)
        a.page.click("#devices-others-btn")
        check("signed out elsewhere: the terminal ends at once", b.until(b.sockets[0].is_closed, 5))
        b.page.reload()
        check("and that device is at the login", b.shows("#login-form"))
        check("only one device is left", a.until(lambda: a.page.locator(".device").count() == 1))
        check("the device that did it stays", a.fetch("GET", "/auth/session")["body"].get("username") == "root")


def asked(browser, state):
    with Visit(browser, "domain", signed_in=state["devices"]["kept"]) as v:
        check("still signed in", v.came_in("root"))
        v.terminal()
        check("the terminal of the host asks for the password", v.shows("#timely-dialog-input"))
        v.page.click("#timely-dialog-cancel")
        v.page.wait_for_timeout(1000)
        check("without it there is no terminal", not v.sockets)
        v.page.click("#shell-connect-btn")
        check("it asks again", v.shows("#timely-dialog-input"))
        v.answer("wrong " + PASSWORD)
        refused = v.until(lambda: v.page.is_visible("#timely-dialog-msg") and "Wrong password" in v.page.inner_text("#timely-dialog-msg"))
        check("a wrong password is refused", refused and not v.sockets)
        v.answer(PASSWORD)
        check("the right one opens the terminal", v.connected())


def form(browser, state):
    with Visit(browser, "domain") as v:
        v.password("root", PASSWORD)
        v.came_in("root")
        page = v.page
        page.click('.pve-tree-pane [data-scope="datacenter"]')
        page.click('.ctx-item[data-tab="backup"]')
        page.wait_for_selector("#sched-form", state="visible")
        value = lambda name: page.eval_on_selector(f'#sched-form [name="{name}"]', "e => e.value")
        first = {n: value(n) for n in ("target_type", "interval_hours", "keep_last", "compression")}

        def drawn_again():
            """The panel does that by itself every few seconds."""
            page.evaluate("document.querySelector('#sched-form').dataset.old = 1")
            return v.until(lambda: page.locator("#sched-form:not([data-old])").count() == 1, 40)

        def choose(name, text, wait=False):
            page.click(f'#sched-form .kf-select:has([name="{name}"]) .kf-select-btn')
            if wait:
                page.wait_for_timeout(9000)
            page.click(f'.kf-select-list .kf-select-item span:text-is("{text}")')

        choose("target_type", "CT")
        page.fill('#sched-form [name="keep_last"]', "7")
        page.click("#main-content h2 >> nth=0")
        check("the page is drawn again", drawn_again())
        check("what was chosen in the form is still there", (value("target_type"), value("keep_last")) == ("ct", "7") and page.is_visible("#sched-ct-wrap") and not page.is_visible("#sched-vm-wrap"))
        choose("compression", "gzip", wait=True)
        page.click("#main-content h2 >> nth=0")
        check("and what is chosen in a list that was open for a while", value("compression") == "gzip" and drawn_again() and value("compression") == "gzip")
        count = lambda: len(v.fetch("GET", "/schedules")["body"]["data"])
        there = count()
        page.click('#sched-form button[type="submit"]')
        check("the schedule is saved", v.until(lambda: count() == there + 1))
        check("and the form is empty again", v.until(lambda: {n: value(n) for n in first} == first) and drawn_again() and {n: value(n) for n in first} == first)
        made = max(v.fetch("GET", "/schedules")["body"]["data"], key=lambda s: s["id"])
        check("as it was chosen", (made["target_type"], made["keep_last"], made["compression"]) == ("ct", 7, "gzip"))
        # After something was saved the page is drawn again in any case, also when a
        # list was opened meanwhile. The answers are slow here, so that this happens.
        page.evaluate("const ask = window.fetch; window.fetch = async (...a) => { if (String(a[0]).includes('/tasks')) await new Promise((go) => setTimeout(go, 3000)); return ask(...a); }")
        page.click('#sched-form button[type="submit"]')
        check("another one is saved", v.until(lambda: count() == there + 2))
        page.click('#sched-form .kf-select:has([name="compression"]) .kf-select-btn')
        page.wait_for_timeout(6000)
        page.click('.kf-select-list .kf-select-item span:text-is("gzip")')
        page.wait_for_timeout(500)
        check("a list that was open while the page was loaded anew keeps its choice", value("compression") == "gzip")
        for s in v.fetch("GET", "/schedules")["body"]["data"]:
            v.fetch("DELETE", f"/schedules/{s['id']}")


STEPS = {"before": before, "after": after, "new": new, "stay": stay, "stayed": stayed, "asked": asked, "form": form}


def main():
    if sys.argv[1:] == ["names"]:
        print(" ".join(NAMES))
        return
    if len(sys.argv) != 3 or sys.argv[1] not in STEPS:
        sys.exit(__doc__)
    from playwright.sync_api import sync_playwright

    state = {}
    if sys.argv[1] != "before":
        with open(sys.argv[2]) as f:
            state = json.load(f)
    with sync_playwright() as p:
        browser = p.chromium.launch(channel="chrome")
        STEPS[sys.argv[1]](browser, state)
        browser.close()
    with open(sys.argv[2], "w") as f:
        json.dump(state, f)


main()
