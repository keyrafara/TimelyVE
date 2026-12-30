#!/usr/bin/env python3
"""Signs in to a panel with Chrome, as people do: with a password, a security
key, a code of an app and a recovery key, under every address the panel has.

  test-login.py names            the names that have to lead to this computer
  test-login.py before STATE     on the old version: makes users and keys
  test-login.py after STATE      on the new version: the same users come in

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

    def __init__(self, browser, where, keys=()):
        self.where, self.origin = where, ORIGINS[where]
        self.context = browser.new_context()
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
        self.page.wait_for_selector("#login-form", state="visible")

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.context.close()

    def password(self, user, password):
        self.page.fill("#login-user", user)
        self.page.fill("#login-pass", password)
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


def main():
    if sys.argv[1:] == ["names"]:
        print(" ".join(NAMES))
        return
    if len(sys.argv) != 3 or sys.argv[1] not in ("before", "after"):
        sys.exit(__doc__)
    from playwright.sync_api import sync_playwright

    state = {}
    if sys.argv[1] == "after":
        with open(sys.argv[2]) as f:
            state = json.load(f)
    with sync_playwright() as p:
        browser = p.chromium.launch(channel="chrome")
        (before if sys.argv[1] == "before" else after)(browser, state)
        browser.close()
    with open(sys.argv[2], "w") as f:
        json.dump(state, f)


main()
