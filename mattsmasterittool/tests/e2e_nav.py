"""Left navigation (app/nav.py): Home pinned; fixed section order; items alphabetized (case-insensitive) inside each
section in ONE list (no nested 'More (N)' expander, 0.31.0); role visibility; active link + open section. Usage: BASE."""
import os, re, sys, html, sqlite3, httpx
sys.path.insert(0, "."); from app.db import hashpw
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1); DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db")
def ok(m): print("PASS", m)
SECTIONS = ["Service Desk", "Assets & Network", "Monitoring", "Security & Compliance", "Operations", "Reports", "Admin"]
def nav(c, path="/tickets"):
    t = c.get(path).text; side = t[t.index('<aside class="side'):t.index("</aside>")]
    out = []
    for d in re.findall(r'<details data-sec=.*?</div></details>', side, re.S):
        g = html.unescape(re.sub(r"<[^>]+>", "", re.search(r"<summary>(.*?)</summary>", d, re.S).group(1))).strip()
        assert '<details class="more"' not in d and "More (" not in d, g
        L = lambda x: [(h, cls, html.unescape(l)) for h, cls, l in re.findall(r'<a href="([^"]+)" class="([^"]*)"[^>]*>(.*?)</a>', x)]
        out.append((g, bool(re.match(r'<details data-sec="\w+" open', d)), L(d), []))
    return out, side
a = httpx.Client(base_url=B, follow_redirects=True, timeout=60); a.post("/login", data={"username": "admin", "password": pw})
db = sqlite3.connect(DB, timeout=10); db.execute("DELETE FROM users WHERE username='nav_net'")
db.execute("INSERT INTO users(username,pw_hash,groups,source) VALUES('nav_net',?,'Network','local')", (hashpw("Nav-pass-1234!"),)); db.commit()
n = httpx.Client(base_url=B, follow_redirects=True, timeout=60); n.post("/login", data={"username": "nav_net", "password": "Nav-pass-1234!"})
for who, c in (("admin", a), ("non-admin", n)):
    N, side = nav(c)
    assert re.search(r'<div class="items top"><a href="/"', side); ok(f"{who}: Home pinned above the sections")
    assert [g for g, *_ in N] == [s for s in SECTIONS if s in [g for g, *_ in N]] and N[0][0] == "Service Desk", [g for g, *_ in N]
    for g, _, core, more in N:
        for part in (core, more):
            labels = [l for _, _, l in part]; assert labels == sorted(labels, key=str.lower), (g, labels)
    ok(f"{who}: fixed section order; no 'More (N)' sub-expander; every section is one alphabetical list")
    on = [(g, h) for g, _, core, more in N for h, cls, _ in core + more if "on" in cls.split()]; assert on == [("Service Desk", "/tickets")], on
    assert [g for g, op, *_ in N if op] == ["Service Desk"]; ok(f"{who}: active link + open section")
A = {h for g, _, core, more in nav(a)[0] if g == "Admin" for h, _, _ in core + more}; Nn = {h for g, _, core, more in nav(n)[0] if g == "Admin" for h, _, _ in core + more}
assert "/settings" in A and "/orgs" in A and {"/health", "/about", "/legal"} <= Nn and "/settings" not in Nn; ok("Admin items admin-only (non-admin: System health + About/Legal)")
labels = {l for g, _, core, more in nav(a)[0] for _, _, l in core + more}; assert {"Tickets", "CMDB", "Customers & API", "Backup & HA", "SBOM & vendor risk", "Server patching", "Software inventory"} <= labels; ok("labels")
N2, _ = nav(a, "/netcfg"); assert [(g, h) for g, _, core, more in N2 for h, cls, _ in core + more if "on" in cls.split()] == [("Assets & Network", "/netcfg")]; ok("active link in another section")
nonadm = {h for g, _, core, more in nav(n)[0] for h, _, _ in core + more}; assert "/grc" not in nonadm and "/vulnscan" not in nonadm and "/isso" in nonadm; ok("Network user does not see ISSO/Auditor-only pages")
# Network patching (/netpatch, RS-144): listed in Operations (alphabetical, asserted above) for admin + Network, hidden from roles outside its VIEW list
ops_a = [(h, l) for g, _, core, more in nav(a)[0] if g == "Operations" for h, _, l in core + more]; assert ("/netpatch", "Network patching") in ops_a, ops_a
ops_n = [(h, l) for g, _, core, more in nav(n)[0] if g == "Operations" for h, _, l in core + more]; assert ("/netpatch", "Network patching") in ops_n; ok("Operations lists Network patching for admin and Network users")
db.execute("DELETE FROM users WHERE username='nav_fin'"); db.execute("INSERT INTO users(username,pw_hash,groups,source) VALUES('nav_fin',?,'Finance','local')", (hashpw("Nav-pass-1234!"),)); db.commit()
f = httpx.Client(base_url=B, follow_redirects=True, timeout=60); f.post("/login", data={"username": "nav_fin", "password": "Nav-pass-1234!"})
assert "/netpatch" not in {h for g, _, core, more in nav(f)[0] for h, _, _ in core + more} and f.get("/netpatch").status_code == 403; ok("Finance user: no Network patching link, /netpatch -> 403")
db.execute("DELETE FROM users WHERE username='nav_fin'"); db.commit()
assert re.search(r'<link rel="icon" href="data:', a.get("/tickets").text), "pages must declare an icon so browsers do not request /favicon.ico (404 console error)"; ok("pages declare an inline icon (no /favicon.ico 404 console error)")
db.execute("DELETE FROM users WHERE username='nav_net'"); db.commit(); print("ALL NAV PASS")
