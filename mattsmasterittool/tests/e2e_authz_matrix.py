"""Route-by-role authorization matrix.
Every GET route from the live OpenAPI schema is opened by every official role:
- a customer-only account gets 403 (friendly page) on everything outside the customer allow-list, GET and POST;
- every staff role: no 500s, and menu pages answer 200 exactly when the menu shows them (can_see);
- role aliases (Helpdesk, Security, Systems) are migrated to official names and keep access;
- the home compliance tile is computed from device checklists. Usage: BASE."""
import os, re, sys, sqlite3, httpx
from concurrent.futures import ThreadPoolExecutor
sys.path.insert(0, ".")
from tests.isolation import require_isolated; require_isolated()
from app import nav
from app.db import GROUPS, canon_groups
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1)
db = sqlite3.connect(os.environ["E2E_DB"]); db.row_factory = sqlite3.Row
H = {"Accept": "text/html"}
def ok(m): print("PASS", m)
def S(n, p):
    c = httpx.Client(base_url=B, follow_redirects=True, timeout=60, headers=H)
    assert "Sign out" in c.post("/login", data={"username": n, "password": p}).text, n; return c

adm = S("admin", pw); P = "Authz-Matrix-Pass-88!"
adm.post("/orgs/new", data={"name": "AZ Acme"})
acme = db.execute("SELECT id FROM orgs WHERE name='AZ Acme'").fetchone()[0]
ROLES = {"az_cust": "Customer", "az_net": "Network", "az_srv": "Server", "az_isso": "ISSO", "az_hd": "Help Desk",
         "az_fin": "Finance", "az_pm": "PM", "az_aud": "Auditor"}
for un, g in ROLES.items():
    adm.post("/users/save", data={"username": un, "password": P, "name": un, "email": f"{un}@e2e.local", "groups": g})
    adm.post(f"/orgs/{acme}/member", data={"username": un, "role": "viewer" if g == "Customer" else "operator"})
assert set(ROLES.values()) <= set(GROUPS); ok("official role list includes every role the routes use (Help Desk added)")

# --- role aliases: helper + DB migration preserve users
assert canon_groups("Helpdesk, Security,Systems,Network,network") == ["Help Desk", "ISSO", "Server", "Network"]; ok("alias names map to official roles, no duplicates")
db.execute("INSERT OR REPLACE INTO users(username,pw_hash,name,email,groups) SELECT 'az_legacy', pw_hash, 'legacy', 'l@e2e.local', 'Helpdesk,Security' FROM users WHERE username='az_hd'"); db.commit()
leg = S("az_legacy", P)
assert leg.get("/statuspage").status_code == 200 and leg.get("/pam").status_code == 200; ok("legacy 'Helpdesk,Security' user keeps Help Desk + security pages at login (runtime canon)")

from app import db as appdb
n_before = db.execute("SELECT COUNT(*) FROM users").fetchone()[0]
appdb.migrate_groups()
assert db.execute("SELECT groups FROM users WHERE username='az_legacy'").fetchone()[0] == "Help Desk,ISSO"
assert db.execute("SELECT COUNT(*) FROM users").fetchone()[0] == n_before and S("az_legacy", P).get("/statuspage").status_code == 200
appdb.migrate_groups(); assert db.execute("SELECT groups FROM users WHERE username='az_legacy'").fetchone()[0] == "Help Desk,ISSO"
ok("role migration rewrites Helpdesk/Security to Help Desk/ISSO, keeps every user and their login, safe to re-run")

# --- route inventory
spec = adm.get("/openapi.json", headers={"Accept": "application/json"}).json()
gets = sorted(p for p, ops in spec["paths"].items() if "get" in ops)
posts = sorted(p for p, ops in spec["paths"].items() if "post" in ops)
assert len(gets) > 200, len(gets); ok(f"route inventory from OpenAPI: {len(gets)} GET, {len(posts)} POST")
SIDE = re.compile(r"logout|download|restore|promote|/poll|/sync|/run\b|keygen|wipe|delete|test-alert|/act\b|/ack|/issue|\.(xlsx|pdf|zip|ckl|cklb|docx)$|/export|/qr\.png|/oauth|/sso/|/scim|/\.well|/agent|/api/|/page/")
PUBLIC = {"/ha/health", "/ha/status", "/ha/snapshot", "/setup/first-admin"}  # load-balancer probes, the standby's token-auth snapshot pull + first-run wizard: no session
def fill(p): return re.sub(r"\{[^}]+\}", "999999", p)
cust = S("az_cust", P)
def cust_check(p):
    path = fill(p)
    r = cust.get(path)
    allowed = nav.customer_may_open({"username": "az_cust", "group_list": ["Customer"]}, path)
    return p, path, r.status_code, allowed, r.text[:4000]
with ThreadPoolExecutor(8) as ex: res = list(ex.map(cust_check, [p for p in gets if not SIDE.search(p)]))
bad = [(p, s) for p, path, s, allowed, _t in res if not allowed and s not in (401, 403) and p not in PUBLIC]
assert not bad, bad[:20]
leaky = [(p, s) for p, path, s, allowed, _t in res if s >= 500]
assert not leaky, leaky[:20]
# pages answer the friendly HTML 403; JSON endpoints (e.g. /about/update-status) answer a JSON 403, and token-auth machine
# endpoints in PUBLIC have no session page at all
friendly = [(p, t) for p, path, s, allowed, t in res if s == 403 and p not in PUBLIC and not t.lstrip().startswith("{")][:5]
unfriendly = [(p, t[:160]) for p, t in friendly if not ("<html" in t.lower() and "for IT staff" in t or "This page is for" in t)]
assert friendly and not unfriendly, unfriendly; ok(f"customer: {sum(1 for r in res if r[2] == 403)} internal GET routes answer the friendly 403; no 500s")
for p in ("/assets", "/finance", "/compliance", "/monitoring", "/findings", "/vault", "/grc", "/cloud", "/licenses", "/reports", "/settings"):
    assert cust.get(p).status_code == 403, p
for p in ("/", "/tickets", "/catalog", "/kb", "/contacts", "/search?q=x"):
    assert cust.get(p).status_code == 200, p
ok("customer: CMDB/Finance/Compliance/etc 403, request pages 200")
assert cust.get("/changes/new").status_code == 403
for p in ("/changes", "/changes?view=cards", "/calendar", "/tickets", "/tickets?view=cards", "/kb", "/contacts"):
    links = set(re.findall(r'href="(/[^"#?]*)', cust.get(p).text))
    dead = [l for l in links if not nav.customer_may_open({"group_list": ["Customer"]}, l) and not l.startswith(("/static", "/theme"))]
    assert not dead, (p, dead)
ok("customer pages link only to pages a customer can open (no staff-only change links)")
pbad = []
for p in posts:
    if SIDE.search(p) and not re.search(r"delete|wipe|restore|promote", p): continue
    path = fill(p)
    if p in PUBLIC or nav.customer_may_open({"group_list": ["Customer"]}, path): continue
    s = cust.post(path, data={}).status_code
    if s not in (401, 403): pbad.append((p, s))
assert not pbad, pbad[:20]; ok("customer: every internal POST route answers 403/401 before doing anything")

# --- staff roles: no 500s on any parameterless GET, menu pages 200 exactly when shown
menu_items = {h: g for h, _l, g, _s in nav.all_items()}
plain = [p for p in gets if "{" not in p and not SIDE.search(p)]
for un, g in ROLES.items():
    if g == "Customer": continue
    c = S(un, P); uu = {"username": un, "group_list": [g]}
    def chk(p): return p, c.get(p).status_code
    with ThreadPoolExecutor(8) as ex: rs = dict(ex.map(chk, plain))
    five = [p for p, s in rs.items() if s >= 500]; assert not five, (un, five[:10])
    for h, grp in menu_items.items():
        if h not in rs or grp in (None, "platform", "tenant_admin"): continue
        want = nav.can_see(uu, grp); s = rs[h]
        assert (s == 200) == want or (not want and s in (403, 404)) , (un, h, s, want)
    ok(f"{g}: {len(rs)} GET routes, no 500s; menu pages open exactly when shown")

# --- compliance tile comes from device checklists
fw = db.execute("SELECT framework_id FROM fw_controls GROUP BY framework_id HAVING COUNT(*) >= 4 LIMIT 1").fetchone()
home = adm.get("/").text
assert "Device checklists" in home and "Compliance passing" not in home; ok("home compliance tile is labelled and sourced from device checklists")
if fw:
    fid = fw[0]; ctl = [r[0] for r in db.execute("SELECT id FROM fw_controls WHERE framework_id=? LIMIT 4", (fid,))]
    aid = db.execute("SELECT id FROM assets WHERE org_id=? LIMIT 1", (acme,)).fetchone()
    if not aid:
        adm.post("/assets/save", data={"name": "az-chk-srv", "type": "Server", "ip": "10.88.0.1", "org_id": str(acme)})
        aid = db.execute("SELECT id FROM assets WHERE name='az-chk-srv'").fetchone()
    aid = aid[0]
    db.execute("DELETE FROM asset_frameworks"); db.execute("DELETE FROM checklist")
    db.execute("INSERT OR IGNORE INTO asset_frameworks(asset_id, framework_id) VALUES(?,?)", (aid, fid))
    for pk, st in zip(ctl, ("NotAFinding", "NotAFinding", "NotAFinding", "Open")):
        db.execute("INSERT OR REPLACE INTO checklist(asset_id, control_pk, status) VALUES(?,?,?)", (aid, pk, st))
    db.commit()
    home = adm.get("/").text
    assert "75%" in home and "3 of 4 checked controls on 1 device" in home, re.findall(r"Device checklists[^<]*", home)
    ok("tile shows 75% = 3 pass of 4 checked from the checklist table")
    assert "Device checklists" not in cust.get("/").text; ok("customer home does not show internal compliance tiles")

# --- sample data: opt-in only, and no shared password
t = open(os.environ["MMIT_PWFILE"]).read()
pws = re.findall(r"password: (\S+)", t)
assert len(pws) >= 7 and len(set(pws)) == len(pws), "seeded accounts must not share a password"
sys.path.insert(0, "tests"); from pwfile import pw_for
assert S("net.demo", pw_for("net.demo")) and httpx.post(B + "/login", data={"username": "net.demo", "password": pw}).status_code == 401
ok("each seeded account has its own random password (admin's does not open net.demo)")
src = open("app/db.py").read()
assert 'os.environ.get("MMIT_SEED_DEMO"' in src and "seed.run()" in src; ok("sample data only seeds with MMIT_SEED_DEMO=1 (or the e2e harness)")

for un in list(ROLES) + ["az_legacy"]: db.execute("DELETE FROM users WHERE username=?", (un,)); db.execute("DELETE FROM org_members WHERE username=?", (un,))
db.commit(); print("ALL AUTHZ MATRIX PASS")
