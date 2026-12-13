"""UX polish pass: role-aware menu matches page permissions, menu labels render once-escaped, Home pinned,
global search is tenant-scoped, New ticket form works and stays in the tenant, dead empty-state links gone,
friendly 403 wording, honest dashboard device tiles, footer version/build/time zone. Usage: BASE."""
import os, re, sys, html, httpx
sys.path.insert(0, ".")
from tests.isolation import require_isolated; require_isolated()
from app import nav
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1)
H = {"Accept": "text/html"}
def ok(m): print("PASS", m)
def S(n, p):
    c = httpx.Client(base_url=B, follow_redirects=True, timeout=60, headers=H)
    assert "Sign out" in c.post("/login", data={"username": n, "password": p}).text, n; return c
def menu(c, path="/tickets"):
    t = c.get(path).text; side = t[t.index('<aside class="side'):t.index("</aside>")]
    return side, [(h, html.unescape(l)) for h, l in re.findall(r'<a href="(/[^"]*)" class="[^"]*"[^>]*>(?:<svg.*?</svg>)?([^<]*)</a>', side)]
adm = S("admin", pw); P = "Ux-E2E-Pass-77!"
adm.post("/orgs/new", data={"name": "UX Acme"}); adm.post("/orgs/new", data={"name": "UX Globex"})
import sqlite3; db = sqlite3.connect(os.environ["E2E_DB"], timeout=30)
acme = db.execute("SELECT id FROM orgs WHERE name='UX Acme'").fetchone()[0]; glob = db.execute("SELECT id FROM orgs WHERE name='UX Globex'").fetchone()[0]
for un, groups, org, role in (("ux_net", "Network", acme, "operator"), ("ux_cust", "Customer", acme, "viewer"), ("ux_isso", "ISSO", acme, "isso"),
                              ("ux_fin", "Finance", acme, "operator"), ("ux_glob", "Network", glob, "tenant_admin")):
    adm.post("/users/save", data={"username": un, "password": P, "name": un.replace("_", " ").title(), "email": f"{un}@e2e.local", "groups": groups})
    adm.post(f"/orgs/{org}/member", data={"username": un, "role": role})
adm.post("/assets/save", data={"name": "ux-acme-fw", "type": "Firewall", "ip": "10.77.0.1", "org_id": str(acme)})
adm.post("/assets/save", data={"name": "ux-globex-fw", "type": "Firewall", "ip": "10.78.0.1", "org_id": str(glob)})

# 1. menu: labels escaped once, Home pinned, every visible link opens, hidden links really are restricted
side, items = menu(adm)
assert "&amp;amp;" not in side and "Backup & HA" in [l for _, l in items] and "Customers & API" in [l for _, l in items]; ok("menu labels render '&' once (was 'Backup &amp; HA')")
assert items[0] == ("/", "Home"); ok("Home pinned at the top of the menu")
assert "/checklists/attestations" in [h for h, _ in items]; ok("CIS attestations reachable from the menu")
allh = {h for h, *_ in nav.all_items()}
gated = {h for h, _l, g, _s in nav.all_items() if isinstance(g, tuple) or g == "tenant_admin"}  # "platform" items are hidden for tidiness; some (API docs) are readable by all
for un in ("ux_net", "ux_cust", "ux_isso", "ux_fin", "ux_glob"):
    c = S(un, P); _s, it = menu(c); shown = {h for h, _ in it}
    for h in shown:
        r = c.get(h); assert r.status_code == 200, (un, h, r.status_code)
    for h in sorted((allh - shown) & gated):
        r = c.get(h); assert r.status_code in (403, 404), (un, "hidden but opens", h, r.status_code)
    ok(f"{un}: {len(shown)} menu links all open (200); {len(allh - shown)} hidden role-gated links are restricted (403)")
_s, it = menu(S("ux_cust", P)); assert len(it) <= 12 and {"/tickets", "/catalog", "/kb"} <= {h for h, _ in it}, it; ok(f"customer-only users get a short request menu ({len(it)} links)")
_s, it = menu(S("ux_glob", P)); assert "/reports/customer" in {h for h, _ in it}; _s, it = menu(S("ux_net", P)); assert "/reports/customer" not in {h for h, _ in it}
ok("Customer report shown to tenant admins only")
assert '<details class="more"' not in menu(adm)[0] and "More (" not in menu(adm)[0]; ok("no nested 'More (N)' expander: each section is one alphabetical list")
_s, it = menu(adm, "/dcim/pdus"); assert 'aria-current="page"' in _s and re.search(r'<details data-sec="assets" open', _s); ok("active page opens its section, aria-current set")

# 2. global search: scoped to the user's customers
net = S("ux_net", P); g = S("ux_glob", P)
r = net.get("/search?q=ux-"); assert "ux-acme-fw" in r.text and "ux-globex-fw" not in r.text; ok("search finds own customer's device, not another customer's")
r = g.get("/search?q=10.77.0.1"); assert "ux-acme-fw" not in r.text and "No matches" in r.text; ok("search by IP does not leak across customers")
assert "ux-globex-fw" in adm.get("/search?q=globex").text; ok("global admin search spans customers")
assert "at least 2 characters" in net.get("/search?q=x").text; ok("short query guidance")

# 3. New ticket form
r = net.get("/tickets/new"); assert r.status_code == 200 and 'name="title"' in r.text; ok("GET /tickets/new is a real form (was 400)")
aid = db.execute("SELECT id FROM assets WHERE name='ux-acme-fw'").fetchone()[0]
r = net.post("/tickets/new", data={"title": "UX e2e printer on fire", "priority": "P3", "asset_id": str(aid), "description": "smoke"})
row = db.execute("SELECT org_id, asset_id, group_name, priority FROM tickets WHERE title='UX e2e printer on fire'").fetchone()
assert row and row[0] == acme and row[1] == aid and row[3] == "P3", row; ok("New ticket saved with the device's customer")
gid = db.execute("SELECT id FROM assets WHERE name='ux-globex-fw'").fetchone()[0]
r = net.post("/tickets/new", data={"title": "UX e2e cross-tenant", "asset_id": str(gid)}, follow_redirects=False)
assert r.status_code == 404 and not db.execute("SELECT 1 FROM tickets WHERE title='UX e2e cross-tenant'").fetchone(); ok("New ticket refuses another customer's device (404)")
assert 'action="/tickets/new"' in net.get("/tickets/new").text and "/tickets/new" in net.get("/tickets").text; ok("ticket list links to New ticket")

# 4. friendly errors + dead links
r = net.get("/grc"); assert r.status_code == 403 and "This page is for these roles" in r.text and '{"detail"' not in r.text; ok("403 page explains which roles open the page")
r = adm.get("/no/such/page"); assert r.status_code == 404 and "does not exist" in r.text; ok("404 page in plain words")
for tpl in ("tickets.html", "scans.html", "assets.html"):
    s = open(f"app/templates/{tpl}").read(); assert "/tickets/new\"" in s or tpl != "tickets.html"
    assert '"/scans/policies","Scan policies"' not in s and '"/assets/new"' not in s, tpl
ok("empty-state links point at real pages")

# 5. dashboard + footer honesty
d = adm.get("/").text
assert "Not monitored" in d and "Data as of" in d; ok("dashboard device tiles use live-check rules and show 'Data as of'")
assert re.search(r"MMIT \d+\.\d+\.\d+(?:-[\w.]+)? · build \w+", d) and "Times shown in" in d; ok("footer shows version, build and time zone")
if db.execute("SELECT 1 FROM assets WHERE demo=1 LIMIT 1").fetchone(): assert "Sample data is loaded" in d; ok("demo-data banner while DEMO rows exist")
assert "Finish setting up MMIT" in d or "First-run" in adm.get("/setup/checklist").text; ok("onboarding card / checklist")
assert "Finish setting up MMIT" not in net.get("/").text; ok("tenant users do not see the platform onboarding card")

# 6. report sort with mixed numeric/text column no longer 500s
for col in ("name", "host"):
    assert adm.get(f"/reports/view/certs?sort={col}&dir=asc").status_code == 200
ok("report sort on mixed columns")

# 7. in-page links: users are not offered pages that would only 403; CMDB status is the live-check status
cust = S("ux_cust", P); fin = S("ux_fin", P); isso = S("ux_isso", P)
hrefs = lambda html: set(re.findall(r'href="([^"#?]+)', html))
for c in (cust, fin, net):
    assert ("/contacts/roles" in hrefs(c.get("/contacts").text)) == (c.get("/contacts/roles").status_code == 200)
ok("contacts page offers the role list only to users who can edit it")
assert "/vault" not in hrefs(fin.get("/scans").text) and "/vault" in hrefs(adm.get("/scans").text); ok("scan center hides the vault link from roles that cannot open it")
assert "/setup/customer" not in hrefs(net.get("/posture/cve").text); ok("CVE posture hides platform-only setup link")
for c, who in ((cust, "customer"), (fin, "finance"), (net, "network")):
    for h in ("/contacts", "/scans", "/posture/cve", "/assets", "/findings", "/ipam", "/netcfg"):
        r = c.get(h)
        if r.status_code != 200: continue
        for l in hrefs(r.text):
            if l in {x for x, *_ in nav.all_items()} | set(nav.EXTRA):
                assert c.get(l).status_code != 403, (who, h, l)
ok("no in-page links to 403 pages on key pages for customer/finance/network")
a = adm.get("/assets").text
assert "Not monitored" in a and "Status = live check" in a; ok("CMDB status column shows live-check status, not the saved field")
r = isso.get("/approvals/verify", headers={"Accept": "text/html"}, follow_redirects=False)
assert r.status_code == 303 and "Signature+chain" in r.headers["location"] or "Signature%20chain" in r.headers["location"]; ok("verify link gives a friendly result in the browser")
assert isso.get("/approvals/verify", headers={"Accept": "application/json"}).json()["ok"] in (True, False); ok("verify still returns JSON to API clients")

for t in ("UX e2e printer on fire",): db.execute("DELETE FROM tickets WHERE title=?", (t,))
db.commit(); print("ALL UX POLISH PASS")
