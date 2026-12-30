#!/usr/bin/env python3
"""Signing in with a real LDAP server (slapd) and a real OpenID Connect server (Dex).

  test-realms.py DEX PASSWORD [PANEL]

Runs as root on a machine with the panel and slapd installed. DEX is its program,
PASSWORD that of root in the panel, PANEL its address (https://127.0.0.1:8006).
Certificates are from a CA made here, and one from nobody.
"""
import html, http.cookiejar, json, os, re, shutil, ssl, subprocess, sys, tempfile, time, urllib.error, urllib.parse, urllib.request

dex, password = sys.argv[1:3]
PANEL = sys.argv[3] if len(sys.argv) > 3 else "https://127.0.0.1:8006"
DIR = tempfile.mkdtemp(prefix="realms-", dir="/var/tmp")
HOST, WRONG = "sso.realm.example", "other.realm.example"
running = []


def ok(what): print("ok    " + what, flush=True)
def fail(what):
    print("FAIL  " + what, flush=True)
    end()
    sys.exit(1)
def check(right, what): ok(what) if right else fail(what)
def end():
    for p in running: p.kill()
    shutil.rmtree(DIR, ignore_errors=True)


def log(name):
    try: return open(f"{DIR}/{name}.log", errors="replace").read()[-600:]
    except OSError: return ""


def run(*command, data=None):
    done = subprocess.run(command, input=data, capture_output=True, text=True)
    if done.returncode: fail(f"{' '.join(command)[:120]}: {(done.stdout + done.stderr)[-600:]} {log('slapd')}")
    return done.stdout


def write(name, text):
    with open(f"{DIR}/{name}", "w") as f: f.write(text)
    return f"{DIR}/{name}"


# --- certificates -------------------------------------------------------------------

os.chmod(DIR, 0o755)
run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=Realm CA", "-addext", "keyUsage=critical,keyCertSign", "-keyout", f"{DIR}/ca.key", "-out", f"{DIR}/ca.pem")
run("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-subj", f"/CN={HOST}", "-keyout", f"{DIR}/key.pem", "-out", f"{DIR}/csr.pem")
run("openssl", "x509", "-req", "-in", f"{DIR}/csr.pem", "-CA", f"{DIR}/ca.pem", "-CAkey", f"{DIR}/ca.key", "-CAcreateserial", "-days", "2", "-extfile", write("ext", f"subjectAltName=DNS:{HOST}\n"), "-out", f"{DIR}/cert.pem")
run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=Another CA", "-keyout", f"{DIR}/ca2.key", "-out", f"{DIR}/ca2.pem")
os.chmod(f"{DIR}/key.pem", 0o644)
if HOST not in open("/etc/hosts").read():
    with open("/etc/hosts", "a") as f: f.write(f"127.0.0.1 {HOST} {WRONG}\n")

# --- slapd ----------------------------------------------------------------------------

os.makedirs(f"{DIR}/db")
modules = next(d for d in ("/usr/lib/ldap", "/usr/libexec/openldap") if os.path.isdir(d))
conf = write("slapd.conf", f"""include /etc/ldap/schema/core.schema
include /etc/ldap/schema/cosine.schema
include /etc/ldap/schema/inetorgperson.schema
modulepath {modules}
moduleload back_mdb
moduleload memberof
moduleload ppolicy
pidfile {DIR}/slapd.pid
TLSCACertificateFile {DIR}/ca.pem
TLSCertificateFile {DIR}/cert.pem
TLSCertificateKeyFile {DIR}/key.pem
database mdb
suffix "dc=realm,dc=example"
rootdn "cn=admin,dc=realm,dc=example"
rootpw admin-pw
directory {DIR}/db
overlay memberof
overlay ppolicy
ppolicy_default "cn=policy,dc=realm,dc=example"
""")
people = "".join(f"""dn: uid={u},ou=people,dc=realm,dc=example
objectClass: inetOrgPerson
uid: {u}
cn: {u}
sn: {u}
mail: {u}@realm.example
userPassword: {u}-password

""" for u in ("ann", "bob", "eve"))
data = write("data.ldif", f"""dn: dc=realm,dc=example
objectClass: dcObject
objectClass: organization
dc: realm
o: realm

dn: ou=people,dc=realm,dc=example
objectClass: organizationalUnit
ou: people

dn: cn=policy,dc=realm,dc=example
objectClass: device
objectClass: pwdPolicy
cn: policy
pwdAttribute: userPassword
pwdLockout: TRUE

{people}dn: cn=ops,dc=realm,dc=example
objectClass: groupOfNames
cn: ops
member: uid=ann,ou=people,dc=realm,dc=example
""")
running.append(subprocess.Popen(["slapd", "-d", "0", "-f", conf, "-h", f"ldap://{HOST}:3389/ ldaps://{HOST}:3636/"], stdout=open(f"{DIR}/slapd.log", "w"), stderr=subprocess.STDOUT))
for _ in range(50):
    if subprocess.run(["ldapsearch", "-x", "-H", f"ldap://{HOST}:3389", "-b", "", "-s", "base"], capture_output=True).returncode == 0: break
    time.sleep(0.2)
run("ldapadd", "-x", "-H", f"ldap://{HOST}:3389", "-D", "cn=admin,dc=realm,dc=example", "-w", "admin-pw", "-f", data)

# --- Dex ---------------------------------------------------------------------------------

config = write("dex.yaml", f"""issuer: https://{HOST}:5556/dex
storage: {{type: memory}}
web: {{https: "{HOST}:5556", tlsCert: {DIR}/cert.pem, tlsKey: {DIR}/key.pem}}
oauth2: {{skipApprovalScreen: true}}
staticClients:
- {{id: panel, secret: panel-secret, name: Panel, redirectURIs: ["{PANEL}/api/v1/auth/oidc/callback"]}}
connectors:
- type: ldap
  id: ldap
  name: LDAP
  config:
    host: {HOST}:3636
    rootCA: {DIR}/ca.pem
    bindDN: cn=admin,dc=realm,dc=example
    bindPW: admin-pw
    userSearch: {{baseDN: "ou=people,dc=realm,dc=example", username: uid, idAttr: uid, emailAttr: mail, nameAttr: cn, preferredUsernameAttr: uid}}
""")
running.append(subprocess.Popen([dex, "serve", config], stdout=open(f"{DIR}/dex.log", "w"), stderr=subprocess.STDOUT))

# --- the panel -------------------------------------------------------------------------------

trust = ssl.create_default_context()
trust.check_hostname, trust.verify_mode = False, ssl.CERT_NONE


def browser():
    return urllib.request.build_opener(urllib.request.HTTPSHandler(context=trust), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))


def call(who, method, path, body=None):
    request = urllib.request.Request(PANEL + "/api/v1" + path, None if body is None else json.dumps(body).encode(), {"content-type": "application/json"}, method=method)
    try:
        with who.open(request, timeout=60) as answer: status, text = answer.status, answer.read()
    except urllib.error.HTTPError as answer: status, text = answer.code, answer.read()
    try: return status, json.loads(text)
    except ValueError: return status, text


def does(what, *request):
    status, answer = call(*request)
    if status >= 300: fail(f"{what}: {status} {answer}")
    if what: ok(what)
    return answer.get("data", answer)


def login(user, word, realm):
    who = browser()
    began = time.monotonic()
    status, answer = call(who, "POST", "/auth/login", {"username": user, "password": word, "realm": realm})
    return (who if status == 200 else None), status, time.monotonic() - began


root, status, _ = login("root", password, "pam")
check(root, "root signs in")
for name in ("corp", "plain", "wrongca", "wrongname", "dead", "sso", "ssobad"): call(root, "DELETE", f"/realms/{name}")
base = "ou=people,dc=realm,dc=example"
def realm(name, **more): does("", root, "POST", "/realms", {"name": name, "kind": "ldap", "endpoint": f"ldaps://{HOST}:3636", "base_dn_or_client": base, "default_role": "looker", "ca_cert_path": f"{DIR}/ca.pem"} | more)
does("", root, "POST", "/access/roles", {"name": "looker", "privileges": ["VM.Audit", "Pool.Audit"]}) if "looker" not in str(does("", root, "GET", "/access/roles")) else None
realm("corp")
vms = [does("", root, "POST", "/vms", {"name": n, "cores": 1, "memory_mb": 64, "disk_gb": 1, "net_mode": "nat"}) for n in ("theirs", "others")]
theirs, others = (v.get("id") or v["config"]["id"] for v in vms)
does("", root, "POST", "/resource-pools", {"id": "team", "vms": [theirs]})
def sees(who): return sorted(v.get("id") or v["config"]["id"] for v in does("", who, "GET", "/vms"))

# --- LDAP ---------------------------------------------------------------------------------------

ann, status, _ = login("ann", "ann-password", "corp")
check(ann, f"a user of the LDAP server signs in ({status})")
check(sees(ann) == [], "and may do nothing yet")
check(login("ann", "bob-password", "corp")[0] is None, "not with another password")
check(login("ann", "", "corp")[0] is None, "not with an empty one")
check(login("nobody", "ann-password", "corp")[0] is None and login("ann,ou=people", "ann-password", "corp")[0] is None and login("*", "ann-password", "corp")[0] is None, "not with a name that does not exist")
does("", root, "POST", "/acls", {"user": "ann@corp", "path": "/pool/team", "role": "looker"})
check(sees(ann) == [theirs], "with a custom role on one pool the user sees its guests and no others")
check(call(ann, "POST", f"/vms/{theirs}/start", {})[0] == 403 and call(ann, "GET", f"/vms/{others}/config")[0] == 403 and call(ann, "GET", "/users")[0] in (200, 403) and "root" not in str(call(ann, "GET", "/users")[1]), "and cannot do more than the role says")
check(sees(login("ANN", "ann-password", "corp")[0]) == [theirs], "the same with another way to write the name")
check(call(root, "POST", "/acls", {"user": "ann@nowhere", "path": "/pool/team", "role": "looker"})[0] == 400, "a permission for a realm that does not exist is refused")
bob = login("bob", "bob-password", "corp")[0]
check(bob and sees(bob) == [], "somebody else has nothing of that")

run("ldapmodify", "-x", "-H", f"ldap://{HOST}:3389", "-D", "cn=admin,dc=realm,dc=example", "-w", "admin-pw", data="dn: uid=eve,ou=people,dc=realm,dc=example\nchangetype: modify\nadd: pwdAccountLockedTime\npwdAccountLockedTime: 000001010000Z\n")
check(login("eve", "eve-password", "corp")[0] is None, "a user who is locked on the server is refused")

realm("wrongca", ca_cert_path=f"{DIR}/ca2.pem")
realm("wrongname", endpoint=f"ldaps://{WRONG}:3636")
realm("plain", endpoint=f"ldap://{HOST}:3389")
check(login("ann", "ann-password", "wrongca")[0] is None, "a certificate of another CA is refused")
check(login("ann", "ann-password", "wrongname")[0] is None, "one for another name too")
check(login("ann", "ann-password", "plain")[0], "ldap:// is encrypted with StartTLS when certificates are checked")
realm("dead", endpoint="ldap://192.0.2.1:389")
who, status, took = login("ann", "ann-password", "dead")
check(who is None and took < 15, f"a server that does not answer does not keep the login waiting ({took:.0f} s)")

synced = does("", root, "POST", "/realms/corp/sync", {"dry_run": False, "bind_dn": "cn=admin,dc=realm,dc=example", "bind_password": "admin-pw"})
check(sorted(synced["users"]) == ["ann", "bob", "eve"] and synced["groups"] == ["ops"], "users and groups are fetched")
acl = next(a["id"] for a in does("", root, "GET", "/acls") if a["user"] == "ann@corp")
does("", root, "DELETE", f"/acls/{acl}")
check(sees(ann) == [], "without the permission nothing is seen any more, in the same session")
does("", root, "POST", "/acls", {"user": "@ops", "path": "/pool/team", "role": "looker"})
check(sees(ann) == [theirs] and sees(bob) == [], "a permission for a group of the server counts for its members")
does("", root, "PUT", "/users/ann", {"enabled": False})
check(login("ann", "ann-password", "corp")[0] is None, "a user who is disabled in the panel is refused")
does("", root, "PUT", "/users/ann", {"enabled": True})

# --- OpenID Connect ---------------------------------------------------------------------------------

for _ in range(50):
    try:
        urllib.request.urlopen(f"https://{HOST}:5556/dex/.well-known/openid-configuration", context=trust).read()
        break
    except OSError: time.sleep(0.2)


def oidc(name, user, word, change=lambda url: url):
    """As a browser does it: to the server, its form, and back."""
    who = browser()
    try:
        with who.open(f"{PANEL}/api/v1/auth/oidc/start?realm={name}", timeout=60) as page: url, text = page.url, page.read().decode()
        if "connector" in text and "<form" not in text: fail("Dex has another page than expected")
        action = urllib.parse.urljoin(url, html.unescape(re.search(r'<form[^>]*action="([^"]+)"', text).group(1)))
        with who.open(action, urllib.parse.urlencode({"login": user, "password": word}).encode(), timeout=60) as page: url, text = page.url, page.read().decode()
    except urllib.error.HTTPError as e: return None, e.code, e.read().decode(errors="replace")
    except AttributeError: return None, 0, text[:300]
    session = call(who, "GET", "/auth/session")[1]
    return (who if isinstance(session, dict) and session.get("authed") else None), 200, str(session)


def sso(name, **more): does("", root, "POST", "/realms", {"name": name, "kind": "oidc", "endpoint": f"https://{HOST}:5556/dex", "base_dn_or_client": "panel", "client_secret": "panel-secret", "default_role": "looker", "ca_cert_path": f"{DIR}/ca.pem"} | more)
sso("sso")
who, status, text = oidc("sso", "bob", "bob-password")
check(who, f"a user of the OpenID Connect server signs in {'' if who else (status, text)}")
check(sees(who) == [], "and may do nothing yet")
does("", root, "POST", "/acls", {"user": "bob@sso", "path": "/pool/team", "role": "looker"})
check(sees(who) == [theirs] and call(who, "POST", f"/vms/{theirs}/start", {})[0] == 403, "with a custom role on one pool the user sees its guests, and can do no more")
check(sees(bob) == [], "the same name in the other realm is somebody else")
check(oidc("sso", "bob", "ann-password")[0] is None, "not with a wrong password")
check(oidc("sso", "eve", "eve-password")[0] is None, "nor a user who is locked")
sso("ssobad", ca_cert_path=f"{DIR}/ca2.pem")
who, status, text = oidc("ssobad", "bob", "bob-password")
check(who is None and status == 400 and "certificate" in text, "a certificate of another CA is refused")
does("", root, "DELETE", "/realms/ssobad")
sso("ssobad", client_secret="another-secret")
check(oidc("ssobad", "bob", "bob-password")[0] is None, "so is a wrong secret of the panel")
status, _ = call(browser(), "GET", "/auth/oidc/callback?code=x&state=y")
check(status == 401, "an answer that nobody asked for is refused")

does("", root, "DELETE", "/realms/sso")
check(not any(a["user"].endswith("@sso") for a in does("", root, "GET", "/acls")), "permissions go with their realm")

for name in ("corp", "plain", "wrongca", "wrongname", "dead", "ssobad"): does("", root, "DELETE", f"/realms/{name}")
check(call(bob, "GET", "/vms")[0] == 401, "and so do the sessions")
for v in (theirs, others): does("", root, "DELETE", f"/vms/{v}?confirm=1")
does("", root, "DELETE", "/resource-pools/team")
for u in ("ann", "bob", "eve"): does("", root, "DELETE", f"/users/{u}")
end()
print("Everything passed")
