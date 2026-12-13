"""Left navigation (app/nav.py): Home pinned; fixed section order; items alphabetized (case-insensitive) inside each
section in ONE list (no nested 'More (N)' expander, 0.31.0); role visibility; active link + open section. Usage: BASE."""
import os, re, sys, html, sqlite3, httpx
sys.path.insert(0, "."); from app.db import hashpw
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1); DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db")
def ok(m): print("PASS", m)
SECTIONS = ["Service Desk", "Inventory", "Operate", "Security & Compliance", "Reports & Finance", "Admin"]   # 0.36.0 IA: Home + six task groups
def nav(c, path="/tickets"):
    t = c.get(path).text; side = t[t.index('<aside class="side'):t.index("</aside>")]
    out = []
    for d in re.findall(r'<details data-sec=.*?</div></details>', side, re.S):
        g = html.unescape(re.sub(r"<[^>]+>", "", re.search(r"<summary>(.*?)</summary>", d, re.S).group(1))).strip()
        assert '<details class="more"' not in d and "More (" not in d, g
        L = lambda x: [(h, cls, html.unescape(l)) for h, cls, l in re.findall(r'<a href="([^"]+)" class="([^"]*)"[^>]*>(.*?)</a>', x)]
        out.append((g, bool(re.match(r'<details data-sec="\w+" open', d)), L(d), [L(b) for b in re.split(r'<span class="subh"', d)]))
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
        for part in more:   # every sub-heading block is alphabetical
            labels = [l for _, _, l in part]; assert labels == sorted(labels, key=str.lower), (g, labels)
    ok(f"{who}: fixed section order; no 'More (N)' sub-expander; every sub-heading block is alphabetical")
    on = [(g, h) for g, _, core, more in N for h, cls, _ in core if "on" in cls.split()]; assert on == [("Service Desk", "/tickets")], on
    assert [g for g, op, *_ in N if op] == ["Service Desk"]; ok(f"{who}: active link + open section")
A = {h for g, _, core, more in nav(a)[0] if g == "Admin" for h, _, _ in core}; Nn = {h for g, _, core, more in nav(n)[0] if g == "Admin" for h, _, _ in core}
assert "/settings" in A and "/orgs" in A and {"/about", "/legal"} <= Nn and "/settings" not in Nn; ok("Admin items admin-only (non-admin: About/Legal)")
labels = {l for g, _, core, more in nav(a)[0] for _, _, l in core}; assert {"Tickets", "CMDB", "Customers & API", "Backup & HA", "SBOM & vendor risk", "Server patching", "Software inventory"} <= labels; ok("labels")
N2, _ = nav(a, "/netcfg"); assert [(g, h) for g, _, core, more in N2 for h, cls, _ in core if "on" in cls.split()] == [("Operate", "/netcfg")]; ok("active link in another section")
nonadm = {h for g, _, core, more in nav(n)[0] for h, _, _ in core}; assert "/grc" not in nonadm and "/vulnscan" not in nonadm and "/isso" in nonadm; ok("Network user does not see ISSO/Auditor-only pages")
# Network patching (/netpatch): listed in Operations (alphabetical, asserted above) for admin + Network, hidden from roles outside its VIEW list
ops_a = [(h, l) for g, _, core, more in nav(a)[0] if g == "Operate" for h, _, l in core]; assert ops_a[:2] == [("/netpatch", "Network patching"), ("/patching", "Server patching")], ops_a
ops_n = [(h, l) for g, _, core, more in nav(n)[0] if g == "Operate" for h, _, l in core]; assert ("/netpatch", "Network patching") in ops_n and ("/health", "System health") in ops_n; ok("Operate opens with Patching (Network + Server) for admin and Network users")
db.execute("DELETE FROM users WHERE username='nav_fin'"); db.execute("INSERT INTO users(username,pw_hash,groups,source) VALUES('nav_fin',?,'Finance','local')", (hashpw("Nav-pass-1234!"),)); db.commit()
f = httpx.Client(base_url=B, follow_redirects=True, timeout=60); f.post("/login", data={"username": "nav_fin", "password": "Nav-pass-1234!"})
assert "/netpatch" not in {h for g, _, core, more in nav(f)[0] for h, _, _ in core} and f.get("/netpatch").status_code == 403; ok("Finance user: no Network patching link, /netpatch -> 403")
db.execute("DELETE FROM users WHERE username='nav_fin'"); db.commit()
assert re.search(r'<link rel="icon" href="data:', a.get("/tickets").text), "pages must declare an icon so browsers do not request /favicon.ico (404 console error)"; ok("pages declare an inline icon (no /favicon.ico 404 console error)")
# 0.36.0: all 83 pre-redesign menu URLs are still in the menu (no link lost, none duplicated) and the Ctrl-K palette data is role-aware
OLD = "/about /apidocs /approvals /assets /assets/lifecycle/edge /assets/lifecycle/eol /assets/lifecycle/property /audit /auditors /backups /calendar /catalog /certauto /certs /changes /checklists/attestations /checklists/manual /circuits /cloud /cmdb/sync /compliance /conmon /contacts /contacts/update /dcim /dcim/library /dcim/pdus /diagnostics /evidence-package /fim /finance /finance/tbm /findings /flows /frameworks /fwrules /grc /health /ipam /ipam/dhcp /ipam/dns /ipsec /isso /jobs /kb /legal /library /licenses /logs /mir /monitoring /netcfg /netcfg/exports /netpatch /oncall /orgs /pam /patching /poam /ports /posture/cve /projects /reports /reports/customer /sbom /scans /scans/imports /settings /settings/backup /settings/sso /settings/time /setup/assign /setup/checklist /setup/customer /software /statuspage /tickets /topology /vault /vendors /vuln-due /vulns /vulnscan".split()
allm = [h for g, _, core, more in nav(a)[0] for h, _, _ in core]; assert sorted(allm) == sorted(OLD) and len(allm) == len(set(allm)) == 83, set(OLD) ^ set(allm); ok("all 83 menu URLs kept, none duplicated")
import json
pal = lambda c: json.loads(html.unescape(re.search(r'<script type="application/json" id="palette-data">(.*?)<\/script>', c.get("/tickets").text, re.S).group(1)))
pa, pn = pal(a), pal(n); assert {x["h"] for x in pa} == set(OLD) | {"/"}; assert "/settings" not in {x["h"] for x in pn} and {x["h"] for x in pn} - {"/"} == {h for g, _, core, more in nav(n)[0] for h, _, _ in core}
ok(f"Ctrl-K palette data matches the role-aware menu (admin {len(pa)}, Network {len(pn)} pages)")
assert re.search(r'<link rel="stylesheet" href="/static/mmit.css\?v=[\w.\-]+">', a.get("/tickets").text) and "--acc" in a.get("/static/mmit.css").text and a.get("/static/mmit.js").status_code == 200; ok("stylesheet + script served from /static with a version query (offline)")
db.execute("DELETE FROM users WHERE username='nav_net'"); db.commit(); print("ALL NAV PASS")
