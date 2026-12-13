"""Live browser E2E for /netpatch (Network patching): sidebar, five tabs (HTTP 200, no JS/console errors, no failed assets),
baseline + patch group + Panorama link, Panorama-before-firewall guardrail block/clear, change drafting, runbook + CSV/JSON downloads,
role matrix and CSRF enforcement; alphabetical Vendor execution & limitations table and the Palo Alto execution panel; FortiGate live REST row, Plans tab links, FortiGate upgrade page against a local fake unlicensed FortiGate, Customer Report network section + XLSX, Evidence Package network CSVs. Needs Playwright + system Chrome/Chromium (E2E_CHROME) or Playwright Firefox (skips cleanly when Playwright is absent). Isolated data only.
Usage: MMIT_PWFILE=... E2E_DB=... python tests/e2e_netpatch_browser.py BASE   (BASE must be an isolated test server)"""
import os, re, sys, sqlite3, json, csv, io, html, zipfile, threading
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlsplit, parse_qs
sys.path.insert(0, ".")
from tests.isolation import require_isolated; require_isolated()
from tests.e2e_skip import skip
if os.environ.get("E2E_PLAYWRIGHT_SITE"): sys.path.append(os.environ["E2E_PLAYWRIGHT_SITE"])   # optional: site-packages of a venv that has Playwright
try:
    from playwright.sync_api import sync_playwright
except Exception:
    skip("playwright not installed (pip install playwright && playwright install firefox)")
from app.db import hashpw

B = (sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8080").rstrip("/")
pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1)
DB = os.environ.get("E2E_DB") or os.environ["ITOPS_DB"]
ok = lambda m: print("PASS", m)
PW = "Np-pass-1234!"
ROLES = {"np_aud": "Auditor", "np_pm": "PM", "np_srv": "Server", "np_net": "Network", "np_isso": "ISSO"}
db = sqlite3.connect(DB, timeout=10)
for u, g in ROLES.items():
    db.execute("DELETE FROM users WHERE username=?", (u,))
    db.execute("INSERT INTO users(username,pw_hash,groups,source) VALUES(?,?,?,'local')", (u, hashpw(PW), g))
db.execute("DELETE FROM org_members WHERE username LIKE 'np\\_%' ESCAPE '\\'")
def cleanup(org):
    ids = [r[0] for r in db.execute("SELECT id FROM assets WHERE org_id=?", (org,))]
    for a in ids:
        for t, c in (("network_patch_group_members", "asset_id"), ("network_patch_managers", "asset_id"), ("change_items", "ref_id")):
            db.execute(f"DELETE FROM {t} WHERE {c}=?" + (" AND kind='asset'" if t == "change_items" else ""), (a,))
        for p in [r[0] for r in db.execute("SELECT id FROM network_patch_plans WHERE asset_id=?", (a,))]: db.execute("DELETE FROM network_patch_audit WHERE plan_id=?", (p,))
        for p in [r[0] for r in db.execute("SELECT id FROM network_patch_plans WHERE asset_id=?", (a,))]: db.execute("DELETE FROM fortigate_patch_exec WHERE plan_id=?", (p,))
        db.execute("DELETE FROM device_creds WHERE asset_id=?", (a,))
        db.execute("DELETE FROM network_patch_plans WHERE asset_id=?", (a,)); db.execute("DELETE FROM assets WHERE id=?", (a,))
    for g in [r[0] for r in db.execute("SELECT id FROM network_patch_groups WHERE org_id=?", (org,))]: db.execute("DELETE FROM network_patch_group_members WHERE group_id=?", (g,))
    for t in ("network_patch_groups", "network_patch_baselines"): db.execute(f"DELETE FROM {t} WHERE org_id=?", (org,))
    for c in [r[0] for r in db.execute("SELECT id FROM changes WHERE title LIKE 'Network device upgrade: NPE2E-%'")]:
        db.execute("DELETE FROM change_items WHERE change_id=?", (c,)); db.execute("DELETE FROM changes WHERE id=?", (c,))
    db.execute("DELETE FROM org_members WHERE org_id=?", (org,)); db.execute("DELETE FROM orgs WHERE id=?", (org,))
for o in [r[0] for r in db.execute("SELECT id FROM orgs WHERE name='NPE2E Org'")]: cleanup(o)
db.execute("INSERT INTO orgs(name,parent_id,ts) VALUES('NPE2E Org',NULL,datetime('now'))")
ORG = db.execute("SELECT id FROM orgs WHERE name='NPE2E Org'").fetchone()[0]
for u in ROLES: db.execute("INSERT INTO org_members(username,org_id,role) VALUES(?,?,'operator')", (u, ORG))
db.commit()
problems = []

FGT_TOKEN = "e2e-fgt-token-" + "Zm9yLWUyZS1vbmx5" * 2     # synthetic; must never reach the DOM
FGT_CFG_SECRET = "E2E-SECRET-CONFIG-VALUE-0123456789"
FGT_SEEN = {"calls": [], "violations": []}
class _FakeUnlicensedFgt(BaseHTTPRequestHandler):
    """Local fake FortiOS REST API on 127.0.0.1 for an UNLICENSED FortiGate: FortiGuard firmware query is refused (403)."""
    def log_message(self, *a): pass
    def _send(self, code, obj=None, raw=None):
        b = raw if raw is not None else json.dumps(obj).encode(); self.send_response(code)
        self.send_header("Content-Type", "application/json" if raw is None else "application/octet-stream"); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        u = urlsplit(self.path); qs = parse_qs(u.query); FGT_SEEN["calls"].append((u.path, self.headers.get("Authorization")))
        if "access_token" in qs: FGT_SEEN["violations"].append(self.path); return self._send(400, {"status": "error"})
        if self.headers.get("Authorization") != f"Bearer {FGT_TOKEN}": return self._send(401, {"status": "error"})
        r = lambda x, **kw: self._send(200, {"http_status": 200, "status": "success", "results": x, **kw})
        if u.path == "/api/v2/monitor/system/status": return r({"model_name": "FortiGate", "model_number": "61E", "model": "FGT61E", "hostname": "e2e-fgt"}, serial="FGT61E0000000000", version="v7.2.8", build=1639)
        if u.path == "/api/v2/monitor/system/firmware": return self._send(403, {"status": "error", "http_status": 403})
        if u.path == "/api/v2/cmdb/system/ha": return r({"mode": "standalone", "uninterruptible-upgrade": "enable"})
        if u.path == "/api/v2/monitor/system/ha-peer": return r([])
        if u.path == "/api/v2/monitor/system/ha-checksums": return r([])
        if u.path == "/api/v2/monitor/system/resource/usage": return r({"cpu": [{"current": 5}], "mem": [{"current": 30}]})
        if u.path == "/api/v2/monitor/system/config/backup": return self._send(200, raw=f"#config-version=FGT61E-7.2.8\nconfig system admin\n edit admin\n set password {FGT_CFG_SECRET}\n next\nend\n".encode())
        return self._send(404, {"status": "error"})
    do_POST = do_GET
_fgt_srv = ThreadingHTTPServer(("127.0.0.1", 0), _FakeUnlicensedFgt); threading.Thread(target=_fgt_srv.serve_forever, daemon=True).start(); FGT_PORT = _fgt_srv.server_address[1]

def watch(page, label):
    page.on("console", lambda m: problems.append(f"{label}: console.{m.type}: {m.text[:200]} @ {m.location.get('url')}") if m.type == "error" else None)
    page.on("pageerror", lambda e: problems.append(f"{label}: pageerror: {str(e)[:200]}"))
    page.on("requestfailed", lambda r: problems.append(f"{label}: requestfailed {r.url} {r.failure}") if not (r.failure == "net::ERR_ABORTED" and ("/runbook.txt" in r.url or "/report." in r.url)) else None)
    page.on("response", lambda r: problems.append(f"{label}: HTTP {r.status} {r.url}") if r.status >= 400 else None)

def login(br, user, pwd):
    ctx = br.new_context(accept_downloads=True, base_url=B); page = ctx.new_page(); watch(page, user)
    page.goto("/login"); page.fill("input[name=username]", user); page.fill("input[name=password]", pwd)
    page.click("form[action='/login'] button.btn"); page.wait_for_load_state("networkidle")
    assert "/login" not in page.url, (user, page.url)
    return ctx, page

def sidebar(page):
    return page.evaluate("""() => [...document.querySelectorAll('aside.side details[data-sec]')].map(d => ({sec: d.querySelector('summary').textContent.trim(),
        links: [...d.querySelectorAll('a')].map(a => ({h: a.getAttribute('href'), t: a.textContent.trim()})), more: !!d.querySelector('details.more')}))""")

def csrf(page): return page.evaluate("() => document.querySelector('meta[name=csrf-token]').content")

with sync_playwright() as pwr:
    chrome = os.environ.get("E2E_CHROME") or next((x for x in ("/usr/bin/google-chrome", "/usr/bin/chromium") if os.path.exists(x)), "")
    br = pwr.chromium.launch(headless=True, executable_path=chrome, args=["--no-sandbox"]) if chrome else pwr.firefox.launch(headless=True)
    ctx, page = login(br, "admin", pw)
    # ---- sidebar
    page.goto("/netpatch"); S = sidebar(page)
    ops = next(s for s in S if s["sec"].startswith("Operate"))
    labels = [l["t"] for l in ops["links"]][:2]   # Operate opens with its Patching block (alphabetical inside the block)
    assert "Network patching" in labels and labels == sorted(labels, key=str.lower) and not any(s["more"] for s in S), labels
    assert any(l["h"] == "/netpatch" for l in ops["links"]) and page.locator("aside.side a.on[href='/netpatch']").count() == 1
    assert "More (" not in page.locator("aside.side").text_content(); ok("sidebar: Operations lists Network patching, alphabetical, active link, no 'More' expander")
    # ---- seed assets through the real asset form
    def add_asset(name, typ, vendor, model, osv):
        page.goto("/assets/0"); page.fill("#f_name", name); page.fill("#f_type", typ); page.fill("#f_vendor", vendor); page.fill("#f_model", model)
        page.select_option("#f_org", label="NPE2E Org"); page.fill("#f_os_version", osv); page.fill("#f_ip", "192.0.2." + str(10 + len(name))); page.click("#assetform button.btn:not(.sec)")
        page.wait_for_load_state("networkidle"); m = re.search(r"/assets/(\d+)", page.url); assert m, page.url; return int(m.group(1))
    pano = add_asset("NPE2E-PANO", "Panorama", "Palo Alto Networks", "Panorama", "PAN-OS 11.1.13-h17")
    pavm = add_asset("NPE2E-PAVM", "Firewall", "Palo Alto Networks", "PA-VM", "PAN-OS 11.1.10")
    ok(f"seeded Panorama asset #{pano} (11.1.13-h17) and PA-VM asset #{pavm} (11.1.10) via the asset form")
    # ---- baselines (UI form): PAN-OS 11.2.4 and Panorama 11.2.16-h3
    page.goto("/netpatch?tab=baselines")
    for vend, tgt, mn in (("Palo Alto PAN-OS", "11.2.4", "10.2.0"), ("Palo Alto Panorama", "11.2.16-h3", "10.2.0")):
        page.select_option("form[action='/netpatch/baselines/save'] select[name=vendor]", label=vend)
        page.select_option("form[action='/netpatch/baselines/save'] select[name=org_id]", label="NPE2E Org"); page.fill("form[action='/netpatch/baselines/save'] input[name=target_version]", tgt); page.fill("form[action='/netpatch/baselines/save'] input[name=min_version]", mn)
        page.click("form[action='/netpatch/baselines/save'] button.btn"); page.wait_for_load_state("networkidle")
        assert f"Baseline saved: {vend} {tgt}" in page.inner_text("body"), page.inner_text(".msg")
    body = page.inner_text("body"); assert "11.2.4" in body and "11.2.16-h3" in body; ok("baselines created through the form (PAN-OS 11.2.4, Panorama 11.2.16-h3)")
    # ---- patch group containing the PA-VM + Panorama
    page.goto("/netpatch?tab=groups"); f = "form[action='/netpatch/groups/save']"
    page.fill(f + " input[name=name]", "NPE2E Lab ring"); page.select_option(f + " select[name=org_id]", label="NPE2E Org"); page.select_option(f + " select[name=ring]", "Lab"); page.fill(f + " input[name=maint_window]", "Sun 02:00-04:00")
    for a in (pano, pavm): page.check(f"{f} input[name=assets][value='{a}']")
    page.click(f + " button.btn"); page.wait_for_load_state("networkidle")
    assert "Patch group 'NPE2E Lab ring' saved (2 devices)" in page.inner_text("body"); ok("patch group created with both devices")
    # ---- link PA-VM to the Panorama manager
    page.goto("/netpatch?tab=baselines"); row = page.locator("form[action='/netpatch/managers/save']", has=page.locator(f"input[name=asset_id][value='{pavm}']"))
    row.locator("select[name=manager_asset_id]").select_option(value=str(pano)); row.locator("button").click(); page.wait_for_load_state("networkidle")
    assert "Managing Panorama for NPE2E-PAVM saved" in page.inner_text("body"); ok("Panorama manager linked to the PA-VM")
    # ---- guardrail: PA-VM -> 11.2.4 above Panorama 11.1.13-h17
    page.goto("/netpatch?tab=overview"); row = page.locator("form[action='/netpatch/plans/new']", has=page.locator(f"input[name=asset_id][value='{pavm}']"))
    row.locator("button").click(); page.wait_for_load_state("networkidle")
    m = re.search(r"/netpatch/plans/(\d+)", page.url); assert m, page.url; plan = int(m.group(1)); txt = page.inner_text("body")
    assert "BLOCKED" in txt and "NPE2E-PANO" in txt and "11.1.13-h17" in txt and re.search(r"status\s+blocked", txt, re.I), txt[:600]
    assert page.locator("button[value=approve]").count() == 0; ctx.request.post(f"/netpatch/plans/{plan}/transition", form={"action": "approve"}, headers={"X-CSRF-Token": csrf(page)}); page.reload(); assert re.search(r"status\s+blocked", page.inner_text("body"), re.I)
    ok(f"guardrail live: PA-VM plan #{plan} to 11.2.4 BLOCKED by Panorama 11.1.13-h17; approve refused")
    # ---- Panorama upgraded to 11.2.16-h3 -> re-check guardrails
    page.goto(f"/assets/{pano}"); page.fill("#f_os_version", "PAN-OS 11.2.16-h3"); page.click("#assetform button.btn:not(.sec)"); page.wait_for_load_state("networkidle")
    page.goto(f"/netpatch/plans/{plan}"); page.click("button[value=recheck]"); page.wait_for_load_state("networkidle")
    txt = page.inner_text("body"); assert "Guardrail passed" in txt and re.search(r"status\s+planned", txt, re.I), txt[:500]
    ok("Panorama bumped to 11.2.16-h3; Re-check guardrails clears the block (plan -> planned)")
    # ---- change request, checks, approve, runbook
    page.click("text=Draft change request"); page.wait_for_load_state("networkidle")
    assert re.search(r"/changes/\d+", page.url) and "Network device upgrade: NPE2E-PAVM" in page.inner_text("body"); cr_url = page.url; ok(f"draft change request created ({cr_url.replace(B, '')})")
    page.goto(f"/netpatch/plans/{plan}"); pre = page.locator("input[name^=pre_]"); post = page.locator("input[name^=post_]")
    assert pre.count() >= 4 and post.count() >= 4, (pre.count(), post.count())
    for i in range(pre.count()): pre.nth(i).check()
    for i in range(post.count()): post.nth(i).check()
    page.click("text=Save checks"); page.wait_for_load_state("networkidle"); assert f"pre-flight {pre.count()}/{pre.count()}" in page.inner_text("body"); ok(f"pre-flight ({pre.count()}) and post-flight ({post.count()}) checks render and save")
    with page.expect_download() as dl: page.click("text=Runbook (.txt)")
    d = dl.value; rb = open(d.path(), encoding="utf-8").read()
    assert d.suggested_filename == f"netpatch-plan-{plan}-runbook.txt" and "Pre-flight checks" in rb and "Post-flight checks" in rb and "NPE2E-PANO" in rb and len(rb) > 500
    ok(f"runbook .txt download ({d.suggested_filename}, {len(rb)} bytes)")
    # ---- exports through the real links + API request
    with page.expect_download() as dl: page.goto("/netpatch") if False else page.evaluate("() => { location.href='/netpatch/report.csv?by=device' }")
    csvs = {}
    for by in ("device", "group", "vendor"):
        r = ctx.request.get(f"/netpatch/report.csv?by={by}"); assert r.status == 200 and "attachment" in r.headers.get("content-disposition", "") and "text/csv" in r.headers["content-type"]
        rows = list(csv.reader(io.StringIO(r.text()))); assert len(rows) >= 2 and len(rows[0]) >= 3, (by, rows[:2]); csvs[by] = rows
    assert any("NPE2E-PAVM" in ",".join(r) for r in csvs["device"]) and any("NPE2E Lab ring" in ",".join(r) for r in csvs["group"]) and any("Palo Alto" in ",".join(r) for r in csvs["vendor"])
    j = ctx.request.get("/netpatch/report.json"); jj = json.loads(j.text()); assert j.status == 200 and jj["devices"] and jj["by_group"] and jj["by_vendor"] and jj["summary"]
    ok(f"exports: CSV device={len(csvs['device'])-1} group={len(csvs['group'])-1} vendor={len(csvs['vendor'])-1} rows; JSON devices={len(jj['devices'])}")
    # ---- all five tabs
    for t in ("overview", "baselines", "groups", "plans", "reports"):
        resp = page.goto(f"/netpatch?tab={t}"); page.wait_for_load_state("networkidle")
        assert resp.status == 200 and page.locator("div.tabs a.on").count() == 1 and page.locator("h1", has_text="Network patching").count() == 1, t
    resp = page.goto(f"/netpatch/plans/{plan}"); assert resp.status == 200
    ok("all 5 tabs + plan page: HTTP 200, one active tab, heading present")

    # ---- Vendor execution & limitations table (alphabetical) + Palo Alto execution panel
    page.goto("/netpatch?tab=overview"); page.wait_for_load_state("networkidle")
    vt = page.locator("h3", has_text="Vendor execution & limitations").locator("xpath=following-sibling::table[1]")
    assert vt.count() == 1, "vendor execution table missing"
    vrows = vt.evaluate("t => [...t.querySelectorAll('tr')].slice(1).map(r => [...r.cells].map(c => c.textContent.trim()))")
    vlabels = [r[0] for r in vrows]
    assert len(vrows) == 15 and vlabels == sorted(vlabels, key=str.lower), vlabels
    vex = {r[0]: (r[1], r[2]) for r in vrows}
    assert vex["Palo Alto PAN-OS"][0].startswith("Live XML API execution") and vex["Palo Alto Panorama"][0].startswith("Live XML API execution"), vex
    assert vex["FortiGate"][0].startswith("Live REST API") and "typed UPGRADE / DOWNGRADE" in vex["FortiGate"][1] and "FortiCare" in vex["FortiGate"][1], vex["FortiGate"]
    assert vex["Ubiquiti"][0] == "Simulated / runbook only" and all(vex[l][0] == "Runbook + compliance" for l in vlabels if not l.startswith("Palo Alto") and l not in ("Ubiquiti", "FortiGate")), vex
    ok(f"Overview: Vendor execution & limitations table renders {len(vrows)} vendors alphabetically (FortiGate live REST API, Palo Alto live XML API, Ubiquiti simulated / runbook only, the rest runbook + compliance)")
    fgt = add_asset("NPE2E-FGT", "Firewall", "Fortinet", "FortiGate 61E", "FortiOS 7.2.8")
    page.goto("/netpatch?tab=baselines"); bf = "form[action='/netpatch/baselines/save']"
    page.select_option(bf + " select[name=vendor]", label="FortiGate"); page.select_option(bf + " select[name=org_id]", label="NPE2E Org"); page.fill(bf + " input[name=target_version]", "7.4.5")
    page.click(bf + " button.btn"); page.wait_for_load_state("networkidle"); assert "Baseline saved: FortiGate 7.4.5" in page.inner_text("body")
    page.goto("/netpatch?tab=overview"); row = page.locator("form[action='/netpatch/plans/new']", has=page.locator(f"input[name=asset_id][value='{fgt}']"))
    row.locator("button").click(); page.wait_for_load_state("networkidle")
    m = re.search(r"/netpatch/plans/(\d+)", page.url); assert m, page.url; fplan = int(m.group(1)); ftxt = page.inner_text("body")
    for sec in ("Pre-flight CLI / GUI (copy / paste):", "Upgrade sequence (vendor-specific):", "Post-flight verification CLI / GUI:", "Rollback commands:", "Vendor limitations:", "diagnose sys flash list"):
        assert sec in ftxt, sec
    assert page.locator("#panos-exec").count() == 0
    r = ctx.request.get(f"/netpatch/plans/{fplan}/runbook.txt"); assert r.status == 200 and "Rollback commands:" in r.text() and "FortiManager first" in r.text()
    ok(f"FortiGate plan #{fplan}: enriched runbook renders on the plan page and in the .txt export (no Palo Alto execution panel)")
    resp = page.goto(f"/netpatch/plans/{plan}"); page.wait_for_load_state("networkidle"); px = page.locator("#panos-exec")
    assert resp.status == 200 and px.count() == 1 and "Palo Alto PAN-OS execution" in px.inner_text(), page.inner_text("body")[:400]
    ptxt = px.inner_text(); assert "Panorama-managed" in ptxt and "Hop plan" in ptxt, ptxt[:400]
    assert px.locator("form[action$='/preflight'] button", has_text="dry-run pre-flight").count() == 1
    ptxt_all = page.inner_text("body"); assert "Rollback commands:" in ptxt_all and "Vendor limitations:" in ptxt_all
    ok(f"Palo Alto plan #{plan}: execution panel renders (mode Panorama-managed, hop plan, dry-run pre-flight control)")
    # ---- Plans tab links, FortiGate upgrade page vs a local fake UNLICENSED FortiGate, Customer Report + Evidence Package UI
    page.goto("/netpatch?tab=plans"); page.wait_for_load_state("networkidle")
    frow = page.locator("table tr", has=page.locator(f"a[href='/netpatch/plans/{fplan}']")); prow = page.locator("table tr", has=page.locator(f"a[href='/netpatch/plans/{plan}']"))
    assert frow.count() == 1 and prow.count() == 1
    fl = frow.locator("a", has_text="FortiGate upgrade"); pl = prow.locator("a", has_text="PAN-OS execution")
    assert fl.count() == 1 and fl.get_attribute("href") == f"/netpatch/plans/{fplan}/fortigate" and frow.locator("a", has_text="PAN-OS execution").count() == 0, frow.inner_text()
    assert pl.count() == 1 and pl.get_attribute("href") == f"/netpatch/plans/{plan}#panos-exec" and prow.locator("a", has_text="FortiGate upgrade").count() == 0, prow.inner_text()
    ok("Upgrade plans tab: 'FortiGate upgrade' link on the FortiGate plan only, 'PAN-OS execution' link on the Palo Alto plan only")
    page.goto(f"/netpatch/plans/{fplan}"); page.wait_for_load_state("networkidle")
    assert page.locator("#fortigate-link").count() == 1 and page.locator("#fortigate-link a", has_text="FortiGate").count() >= 1; ok("FortiGate plan page: FortiGate (FortiOS) execution card with link")
    fid = db.execute("SELECT id FROM assets WHERE id=?", (fgt,)).fetchone()[0]
    from app.cloud import enc as _enc
    db.execute("DELETE FROM device_creds WHERE asset_id=?", (fid,))
    db.execute("INSERT INTO device_creds(asset_id,method,vendor,host,port,creds_enc,verify_tls,enabled) VALUES(?,?,?,?,?,?,?,?)", (fid, "api", "fortinet", "127.0.0.1", FGT_PORT, _enc({"api_token": FGT_TOKEN}), 1, 1)); db.commit()
    resp = page.goto(f"/netpatch/plans/{fplan}/fortigate"); page.wait_for_load_state("networkidle")
    assert resp.status == 200 and "FortiGate upgrade / pre-flight" in page.inner_text("h1"), resp.status
    assert page.locator("meta[name=csrf-token]").get_attribute("content") and len(csrf(page)) >= 16
    pf = "form[action='/netpatch/plans/%d/fortigate/preflight']" % fplan
    assert page.locator(pf).count() == 1 and page.locator(pf + " input[name=csrf_token]").get_attribute("value") and page.locator(pf + " input[name=vdom]").input_value() == "root"
    assert page.locator(pf + " input[name=insecure_tls][type=checkbox]").count() == 1 and not page.locator(pf + " input[name=insecure_tls]").is_checked()
    opts = page.locator(pf + " select[name=source] option").evaluate_all("o => o.map(x => [x.value, x.textContent.trim()])")
    assert [v for v, _t in opts] == ["fortiguard", "upload"] and "Upload a firmware file" in opts[1][1] and page.locator(pf + " select[name=source]").input_value() == "fortiguard", opts
    modes = page.locator("#fortigate-modes").inner_text()
    assert page.locator("#fortigate-modes li").count() == 3 and "FortiManager-managed" in modes and "upgrade FortiManager first" in modes and "Standalone, licensed / online" in modes and "built-in FortiGate upgrade button" in modes and "intermediate OS version" in modes and "Offline / air-gapped / unlicensed" in modes and "source: upload" in modes and "reboots" in modes, modes
    assert page.locator("form[action$='/fortigate/execute']").count() == 0   # no execute control before an approved plan with a passing pre-flight
    ok("GET /netpatch/plans/<id>/fortigate: HTTP 200, CSRF token, pre-flight form (VDOM, TLS opt-in unchecked, image source selector), three real-world upgrade modes spelled out")
    # unlicensed device, FortiGuard source -> clean failure with upload guidance
    page.fill(pf + " input[name=vdom]", "root"); page.select_option(pf + " select[name=source]", "fortiguard"); page.click(pf + " button"); page.wait_for_load_state("networkidle")
    body = page.inner_text("body"); html_ = page.content()
    assert "FortiOS pre-flight FAILED" in body, body[:600]
    assert "unlicensed" in body and "Upload a firmware file" in body and "source: upload" in body and "download the .out image from the Fortinet support site" in body, body[:900]
    assert "TLS verify on" in body and re.search(r"Read-only pre-flight .* failed", body), body[:900]
    assert FGT_TOKEN not in html_ and FGT_CFG_SECRET not in html_ and "access_token" not in html_ and "Bearer" not in html_ and "api_token" not in html_
    assert "preflight failed" in page.locator("#fortigate-exec").inner_text() and page.locator("form[action$='/fortigate/execute']").count() == 0
    ok("unlicensed FortiGate (fake, 127.0.0.1): FortiGuard pre-flight fails cleanly in the DOM with upload (.out) guidance, no token or config secret in the page")
    # same device, Upload source + lab TLS opt-in -> pre-flight passes, firmware inventory is advisory only
    page.select_option(pf + " select[name=source]", "upload"); page.check(pf + " input[name=insecure_tls]"); page.click(pf + " button"); page.wait_for_load_state("networkidle")
    body = page.inner_text("body"); html_ = page.content()
    assert re.search(r"Read-only pre-flight .* passed", body) and "FortiOS pre-flight passed" in body and "image source upload" in body and "OFF (lab self-signed opt-in)" in body and "Upload selected: OK" in body, body[:1200]
    assert FGT_TOKEN not in html_ and FGT_CFG_SECRET not in html_ and "access_token" not in html_
    assert not FGT_SEEN["violations"] and FGT_SEEN["calls"] and all(a == f"Bearer {FGT_TOKEN}" for _p, a in FGT_SEEN["calls"]), FGT_SEEN
    ej = ctx.request.get(f"/netpatch/plans/{fplan}/fortigate/exec.json"); assert ej.status == 200 and FGT_TOKEN not in ej.text() and FGT_CFG_SECRET not in ej.text() and json.loads(ej.text())["plan"] == fplan
    ok(f"unlicensed FortiGate + Upload source: pre-flight passes (TLS opt-in shown OFF), device saw {len(FGT_SEEN['calls'])} Bearer-header-only calls, 0 tokens in query strings, 0 secrets in HTML / JSON")
    # ---- Customer Report: Network firmware & patching
    resp = page.goto(f"/reports/customer?org={ORG}"); page.wait_for_load_state("networkidle"); assert resp.status == 200, resp.status
    card = page.locator("div.card", has=page.locator("h3", has_text="Network firmware & patching")); assert card.count() == 1
    ctxt = card.inner_text(); assert "Network devices" in ctxt and "Compliant" in ctxt and "Behind Baseline" in ctxt and "Upgrade plans:" in ctxt and "NPE2E-FGT" in ctxt and "NPE2E-PAVM" in ctxt, ctxt[:600]
    tiles = card.locator(".tile .n").all_inner_texts(); assert len(tiles) == 7 and tiles[0] == "3", tiles          # 3 network devices: Panorama, PA-VM, FortiGate
    tabs = card.locator("table"); assert tabs.count() == 3, tabs.count()                                       # vendor, devices, upgrade plans
    vend = tabs.nth(0).evaluate("t => [...t.querySelectorAll('tr')].slice(1).map(r => r.cells[0].textContent.trim())"); assert vend and vend == sorted(vend, key=str.lower) and "FortiGate" in vend and "Palo Alto PAN-OS" in vend, vend
    devh = tabs.nth(1).evaluate("t => [...t.querySelectorAll('th')].map(c => c.textContent.trim())"); assert devh == ["Device", "Vendor", "Model", "Current version", "Target baseline", "Status", "Managing Panorama"], devh
    devr = tabs.nth(1).evaluate("t => [...t.querySelectorAll('tr')].slice(1).map(r => [...r.cells].map(c => c.textContent.trim()))"); assert {r[0] for r in devr} == {"NPE2E-FGT", "NPE2E-PANO", "NPE2E-PAVM"}, devr
    planh = tabs.nth(2).evaluate("t => [...t.querySelectorAll('th')].map(c => c.textContent.trim())"); assert planh == ["#", "Device", "Vendor", "Current → target", "Status", "Guardrail", "Change"], planh
    planr = tabs.nth(2).evaluate("t => [...t.querySelectorAll('tr')].slice(1).map(r => [...r.cells].map(c => c.textContent.trim()))"); assert {r[1] for r in planr} >= {"NPE2E-FGT", "NPE2E-PAVM"}, planr
    assert FGT_TOKEN not in page.content() and FGT_CFG_SECRET not in page.content()
    ok(f"Customer Report: Network firmware & patching renders (7 count tiles, {len(vend)}-vendor alphabetical table, {len(devr)} devices, {len(planr)} upgrade plans)")
    xl = page.locator("a", has_text="Download XLSX").get_attribute("href"); assert xl.startswith("/reports/customer.xlsx") and f"org={ORG}" in xl, xl
    xr = ctx.request.get(xl); xb = xr.body(); assert xr.status == 200 and "spreadsheetml" in xr.headers["content-type"] and xb[:2] == b"PK", (xr.status, xr.headers)
    zf = zipfile.ZipFile(io.BytesIO(xb)); assert zf.testzip() is None and "xl/workbook.xml" in zf.namelist()
    from openpyxl import load_workbook
    wb = load_workbook(io.BytesIO(xb), read_only=True); sn = wb.sheetnames; assert {"Network firmware", "Network firmware vendors", "Network firmware devices"} <= set(sn), sn
    dv = [r[0] for r in wb["Network firmware devices"].iter_rows(min_row=2, values_only=True)]; assert {"NPE2E-FGT", "NPE2E-PANO", "NPE2E-PAVM"} <= set(dv), dv
    ok(f"Customer Report XLSX export: HTTP 200, valid workbook ({len(xb)} bytes, {len(sn)} sheets incl. Network firmware / vendors / devices)")
    # ---- Evidence Package page
    resp = page.goto("/evidence-package"); page.wait_for_load_state("networkidle"); assert resp.status == 200 and page.locator("h1", has_text="Audit evidence package").count() == 1
    desc = page.locator("p.muted").first.inner_text(); assert "network-device firmware compliance and upgrade plans" in desc, desc[:300]
    codes = page.locator("p.muted").first.locator("code").all_inner_texts(); assert "network/network_patching_compliance.csv" in codes and "network/network_upgrade_plans.csv" in codes, codes
    page.select_option("form[action='/evidence-package/build'] select[name=org_id]", label="NPE2E Org"); page.click("form[action='/evidence-package/build'] button.btn"); page.wait_for_load_state("networkidle")
    assert page.locator("a[href$='/download']").count() >= 1; dl_href = page.locator("a[href$='/download']").first.get_attribute("href")
    zr = ctx.request.get(dl_href); zz = zipfile.ZipFile(io.BytesIO(zr.body())); zn = zz.namelist()
    assert zr.status == 200 and "network/network_patching_compliance.csv" in zn and "network/network_upgrade_plans.csv" in zn and "manifest.json" in zn, zn
    nets = zz.read("network/network_patching_compliance.csv").decode() + zz.read("network/network_upgrade_plans.csv").decode(); assert "NPE2E-FGT" in nets and FGT_TOKEN not in nets and FGT_CFG_SECRET not in nets
    mf = json.loads(zz.read("manifest.json")); assert "network/network_patching_compliance.csv" in json.dumps(mf) and "network/network_upgrade_plans.csv" in json.dumps(mf)
    assert "network_patching_compliance.csv" in zz.read("README.txt").decode()
    ok(f"Evidence Package page: network CSV descriptions shown; built package ({len(zn)} files) carries both network CSVs in the manifest and README, no tokens")
    # ---- roles + CSRF
    def code(c, method, path, data=None, tok=None):
        h = {"X-CSRF-Token": tok} if tok else {}
        r = (c.request.get(path, max_redirects=0) if method == "GET" else c.request.post(path, form=data or {}, headers=h, max_redirects=0)); return r.status
    wr = [("/netpatch/groups/save", {"name": "rolecheck", "org_id": str(ORG)}), ("/netpatch/plans/new", {"asset_id": str(pavm), "target_version": "11.2.4"}),
          ("/netpatch/managers/save", {"asset_id": str(pavm), "manager_asset_id": "0"})]
    bl = ("/netpatch/baselines/save", {"vendor": "vyos", "target_version": "1.4.1", "org_id": str(ORG)})
    for u, g in ROLES.items():
        c2, p2 = login(br, u, PW); t = csrf(p2); p2.goto("/netpatch"); t = csrf(p2)
        assert all(code(c2, "GET", f"/netpatch?tab={x}") == 200 for x in ("overview", "baselines", "groups", "plans", "reports")), u
        ex_ = [code(c2, "GET", "/netpatch/report.csv?by=vendor"), code(c2, "GET", "/netpatch/report.json"), code(c2, "GET", f"/netpatch/plans/{plan}/runbook.txt"), code(c2, "GET", f"/netpatch/plans/{plan}")]; assert ex_ == [200] * 4, (u, ex_)
        navl = [l["t"] for s in sidebar(p2) for l in s["links"]]; assert "Network patching" in navl, (u, navl)
        w = [code(c2, "POST", p, d, t) for p, d in wr]; b = code(c2, "POST", *bl, tok=t)
        if g == "Network": assert all(x in (302, 303) for x in w + [b]), (u, w, b)
        elif g == "ISSO": assert w == [403] * 3 and b in (302, 303), (u, w, b)
        else: assert w == [403] * 3 and b == 403, (u, w, b)
        btn = {"groups": p2.goto("/netpatch?tab=groups") and p2.locator("form[action='/netpatch/groups/save']").count(), "base": p2.goto("/netpatch?tab=baselines") and p2.locator("form[action='/netpatch/baselines/save']").count()}
        assert (btn["groups"] > 0) == (g == "Network") and (btn["base"] > 0) == (g in ("Network", "ISSO")), (u, btn)
        ok(f"role {g}: read pages/exports 200; writes {w}; baseline write {b}; write forms shown correctly {btn}"); c2.close()
    t = csrf(page); page.goto("/netpatch")
    nt = [code(ctx, "POST", "/netpatch/groups/save", {"name": "nocsrf", "org_id": str(ORG)}), code(ctx, "POST", "/netpatch/baselines/save", {"vendor": "vyos", "target_version": "1.4.1", "org_id": str(ORG)}),
          code(ctx, "POST", f"/netpatch/plans/{plan}/transition", {"action": "block"}), code(ctx, "POST", f"/netpatch/plans/{plan}/change", {})]
    assert nt == [403] * 4, nt; assert code(ctx, "POST", "/netpatch/groups/save", {"name": "withcsrf-ok", "org_id": str(ORG)}, tok=csrf(page)) in (302, 303)
    ok("CSRF: POSTs without a token -> 403 (group, baseline, transition, change); with the page token -> accepted")
    ctx.close(); br.close()
db.execute("DELETE FROM users WHERE username IN ('np_aud','np_pm','np_srv','np_net','np_isso')"); cleanup(ORG); db.commit()
if problems:
    print("PROBLEMS:"); [print("  ", p) for p in sorted(set(problems))]; sys.exit(1)
ok("zero console errors, zero uncaught page errors, zero failed requests, zero 4xx/5xx page responses across all browser contexts")
print("ALL NETPATCH BROWSER PASS")
