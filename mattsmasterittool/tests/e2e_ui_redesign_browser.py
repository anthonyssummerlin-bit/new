"""0.36.0 UI redesign browser E2E (real headless Chrome, isolated server only): Executive Home (light + dark) with the 4-card
health strip, sidebar groups with sub-headings, the Ctrl-K / Cmd-K command palette (open, filter, keyboard jump, pin, record search
hand-off, Esc), CMDB per-column filters + Export menu + density toggle, /netpatch filter bar + coloured status pills, Reports primary
action + Download menu, /about. Zero uncaught page errors and zero console errors. Optional screenshots: E2E_SHOTS=<dir>.
Usage: MMIT_PWFILE=... python tests/e2e_ui_redesign_browser.py BASE"""
import os, re, sys
sys.path.insert(0, ".")
from tests.isolation import require_isolated; require_isolated()
from tests.e2e_skip import skip
if os.environ.get("E2E_PLAYWRIGHT_SITE"): sys.path.append(os.environ["E2E_PLAYWRIGHT_SITE"])
try:
    from playwright.sync_api import sync_playwright
except Exception:
    skip("playwright not installed (pip install playwright)")
B = (sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8811").rstrip("/")
pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1)
SHOTS = os.environ.get("E2E_SHOTS", "")
ok = lambda m: print("PASS", m)
errs = []
with sync_playwright() as pwr:
    chrome = os.environ.get("E2E_CHROME") or next((x for x in ("/usr/bin/google-chrome", "/usr/bin/chromium") if os.path.exists(x)), "")
    br = pwr.chromium.launch(headless=True, executable_path=chrome, args=["--no-sandbox"]) if chrome else pwr.firefox.launch(headless=True)
    ctx = br.new_context(base_url=B, viewport={"width": 1440, "height": 900}, accept_downloads=True); page = ctx.new_page(); page.set_default_timeout(15000)
    page.on("console", lambda m: m.type == "error" and errs.append("console: " + m.text[:200]))
    page.on("pageerror", lambda e: errs.append("pageerror: " + str(e)[:200]))
    page.goto("/login"); page.fill("input[name=username]", "admin"); page.fill("input[name=password]", pw); page.click("form[action='/login'] button.btn"); page.wait_for_load_state("networkidle")
    def shot(name):
        if SHOTS: os.makedirs(SHOTS, exist_ok=True); page.screenshot(path=os.path.join(SHOTS, name))
    def theme(t): page.goto(f"/theme/{t}?back=/"); page.wait_for_load_state("networkidle")
    # ---- Home
    for t, name in (("dark", "01-home-dark.png"), ("light", "02-home-light.png")):
        theme(t); page.goto("/"); page.wait_for_load_state("networkidle")
        assert page.locator("html").get_attribute("data-theme") == t
        cards = page.locator("#health-strip a.kpi"); assert cards.count() == 4, cards.count()
        labels = [x.strip().upper() for x in page.locator("#health-strip .kl").all_inner_texts()]
        assert labels == ["OUT OF COMPLIANCE", "PENDING PATCHES", "EXPIRING CERTIFICATES", "UNHEALTHY DEVICES"], labels
        hrefs = [cards.nth(i).get_attribute("href") for i in range(4)]; assert hrefs[0].startswith("/findings") and hrefs[2] == "/certs" and hrefs[3].startswith("/monitoring"), hrefs
        assert page.locator("h2", has_text="Needs attention").count() == 1 and page.locator(".tiles").count() == 0
        bg = page.evaluate("getComputedStyle(document.body).backgroundColor"); assert (bg == "rgb(11, 15, 23)") == (t == "dark"), bg
        shot(name); ok(f"Home ({t}): 4-card health strip with links, Needs attention, no tile wall, stylesheet applied")
    for h in hrefs: assert ctx.request.get(h).status == 200, h
    ok("every health card opens its filtered list (200)")
    theme("dark")
    # ---- sidebar
    secs = page.evaluate("() => [...document.querySelectorAll('aside.side details[data-sec]')].map(d => d.querySelector('summary').textContent.trim())")
    assert secs == ["Service Desk", "Inventory", "Operate", "Security & Compliance", "Reports & Finance", "Admin"], secs
    subs = page.evaluate("() => [...document.querySelectorAll('aside.side details[data-sec=sec] .subh')].map(s => s.textContent)")
    assert subs == ["Vulnerabilities", "Compliance & Audit", "Access"], subs; ok("sidebar: Home + six groups; Security & Compliance sub-headings")
    # ---- Ctrl-K palette
    page.goto("/tickets"); page.wait_for_load_state("networkidle")
    page.keyboard.press("Control+k"); pal = page.locator(".pal"); assert pal.count() == 1 and pal.locator("input").evaluate("e => e === document.activeElement")
    assert pal.locator("li.hd", has_text="All pages").count() == 1 and pal.locator("li[data-h]").count() >= 84
    pal.locator("input").fill("netw pat"); pal.locator("input").fill("network pa")
    first = pal.locator("li.sel"); assert first.get_attribute("data-h") == "/netpatch", first.inner_text()
    assert pal.locator("li[data-h^='/search?q=']").count() == 1; ok("Ctrl-K opens the palette; substring search ranks Network patching first; record search hand-off offered")
    pal.locator("li.sel .pin").click(); assert page.locator("#pinned a[href='/netpatch']").count() == 1; ok("pin from the palette shows the page under Pinned in the sidebar")
    page.keyboard.press("Enter"); page.wait_for_url("**/netpatch"); ok("Enter jumps to the page")
    page.keyboard.press("Control+k"); page.locator(".pal input").fill("cmdb"); shot("06-cmd-k-dark.png")
    assert page.locator(".pal li.hd", has_text="Records").count() == 1
    page.keyboard.press("Escape"); assert page.locator(".pal").count() == 0; ok("Esc closes the palette")
    page.keyboard.press("Control+k"); page.locator(".pal input").fill("zzqx-tkt"); page.locator(".pal li[data-h^='/search?q=']").click(); page.wait_for_url("**/search?q=zzqx-tkt"); ok("palette hands free text to /search (global record search kept)")
    page.goto("/"); page.wait_for_load_state("networkidle"); page.locator(".pal").count() == 0
    page.locator(".gsearch [data-palette-open]").click(); assert page.locator(".pal").count() == 1; page.keyboard.press("Escape")
    page.keyboard.press("Control+k"); page.locator(".pal input").fill(""); assert page.locator(".pal li.hd", has_text="Recent").count() == 1; page.keyboard.press("Escape"); ok("top-bar shortcut opens the palette; Recent pages listed")
    # ---- user menu
    page.locator(".umenu summary").click(); assert page.locator(".umenu .menu a", has_text="Sign out").is_visible(); page.locator(".umenu summary").click(); ok("single user menu holds theme + Sign out")
    # ---- netpatch
    page.goto("/netpatch"); page.wait_for_load_state("networkidle")
    assert page.locator("form.fbar select[name=vendor]").count() == 1 and page.locator("form.fbar select[name=group]").count() == 1
    fb = page.locator("form.fbar").bounding_box(); assert fb["height"] < 90, fb
    pills = page.locator("table .pill").evaluate_all("ps => ps.map(p => getComputedStyle(p).backgroundColor)")
    assert page.locator("#np-strip a.kpi").count() == 4 and page.locator("main .tiles").count() == 0; ok("/netpatch: 4-card KPI strip (no tile grid)")
    shot("03-netpatch-dark.png"); ok(f"/netpatch: inline filter bar ({int(fb['height'])}px), {len(pills)} status pills")
    # ---- CMDB
    page.goto("/assets"); page.wait_for_load_state("networkidle")
    cf = page.locator("table.cmdb tr.cf input"); assert cf.count() >= 10, cf.count()
    rows = page.locator("table.cmdb tbody tr:not(.lt-hide)").count()
    name0 = page.locator("table.cmdb tbody tr td:nth-child(2) a").first.inner_text().strip() if rows else ""
    if name0:
        page.locator("table.cmdb tr.cf input[aria-label='Filter Name']").fill(name0)
        assert 1 <= page.locator("table.cmdb tbody tr:not(.lt-hide)").count() <= rows
        page.locator("table.cmdb tr.cf input[aria-label='Filter Name']").fill("")
    page.locator(".ph .xmenu summary").click(); xs = page.locator(".ph .xmenu .menu a").all_inner_texts(); assert xs[:4] == ["CSV", "Excel (XLSX)", "JSON", "PDF"], xs
    for f in ("csv", "xlsx"):
        r = ctx.request.get(f"/export/assets?fmt={f}"); assert r.status == 200 and len(r.body()) > 20, f
    r = ctx.request.get("/api/assets"); assert r.status == 200 and isinstance(r.json(), list)
    page.locator(".ph .xmenu summary").click()
    page.locator(".density button[data-d=compact]").click(); assert "compact" in page.locator("body").get_attribute("class")
    page.locator(".density button[data-d=comfortable]").click()
    hdr_pos = page.locator("table.cmdb th").first.evaluate("e => getComputedStyle(e).position"); assert hdr_pos == "sticky"
    hs = page.locator("table.cmdb tbody tr:not(.lt-hide)").evaluate_all("rs => rs.map(r => r.getBoundingClientRect().height)")
    assert hs and max(hs) < 44, hs; ok(f"CMDB rows are single-line (tallest {max(hs):.0f}px, badges inline)")
    shot("04-cmdb-assets-dark.png"); ok(f"CMDB: per-column filters ({cf.count()}), Export menu CSV/XLSX/JSON/PDF downloads, density toggle, sticky header")
    # ---- Reports
    theme("light"); page.goto("/reports"); page.wait_for_load_state("networkidle")
    prim = page.locator("table a.btn:not(.sec)").count(); n = page.locator("table tbody tr").count()
    assert prim == n and page.locator("table a.btn.green").count() == 0 and page.locator("table details.xmenu").count() == n
    page.locator("table details.xmenu summary").first.click(); assert page.locator("table details.xmenu[open] .menu a", has_text="JSON").count() == 1
    page.locator("table details.xmenu summary").first.click()
    shot("05-reports-light.png"); ok(f"Reports: one primary Open per row ({n}), downloads in a menu")
    theme("dark"); page.goto("/about"); page.wait_for_load_state("networkidle"); assert page.locator("h1").count() >= 1 and page.locator(".facts #about-version").count() == 1 and page.locator("#upd-tracker").count() == 1; shot("07-about-dark.png"); ok("/about renders")
    theme("system")
    br.close()
assert not errs, errs; ok("0 uncaught page errors, 0 console errors")
print("ALL UI REDESIGN PASS")
