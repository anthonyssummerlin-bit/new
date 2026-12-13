"""browser E2E: the live update progress bar on /about (real headless Chrome, isolated server only).
Drives the progress files the root helper writes, intercepts /about/update-status to simulate a service restart (connection refused, 502/503/504,
a new version answering, a signed-out session), and checks the bar, stage list, restart message, 100% finish, failure (amber / red) display,
scheduled banner + Cancel, the immediate busy bar with double-submit protection, and zero JS errors / uncaught page errors.
Needs Playwright + system Chrome/Chromium (E2E_CHROME); skips cleanly without Playwright. Isolated data only.
Usage: MMIT_PWFILE=... ITOPS_DB=... python tests/e2e_update_progress_browser.py BASE"""
import os, re, sys, json, time, pathlib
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
DB = os.environ.get("E2E_DB") or os.environ["ITOPS_DB"]
UD = pathlib.Path(os.path.dirname(os.path.abspath(DB))) / "updates"; UD.mkdir(parents=True, exist_ok=True)
ok = lambda m: print("PASS", m)
js_errors, expected_net, other_console = [], [], []
TARGET = "99.9.9"

def clear():
    for f in UD.glob("install-*.json"): f.unlink()
def put(name, obj): (UD / f"install-{name}.json").write_text(json.dumps(obj))
def progress(stage, pct, msg="", **kw): put("progress", {"version": TARGET, "stage": stage, "percent": pct, "message": msg, "updated": int(time.time()), **kw})
def verified_stub(): pass

with sync_playwright() as pwr:
    chrome = os.environ.get("E2E_CHROME") or next((x for x in ("/usr/bin/google-chrome", "/usr/bin/chromium") if os.path.exists(x)), "")
    br = pwr.chromium.launch(headless=True, executable_path=chrome, args=["--no-sandbox"]) if chrome else pwr.firefox.launch(headless=True)
    ctx = br.new_context(base_url=B, viewport={"width": 1200, "height": 900}); page = ctx.new_page(); page.set_default_timeout(15000)
    def on_console(m):
        if m.type != "error": return
        url = (m.location or {}).get("url", "")
        (expected_net if ("update-status" in url and m.text.startswith("Failed to load resource")) else other_console).append(f"{m.text[:160]} @ {url}")
    page.on("console", on_console); page.on("pageerror", lambda e: js_errors.append(str(e)[:200]))
    page.goto("/login"); page.fill("input[name=username]", "admin"); page.fill("input[name=password]", pw); page.click("form[action='/login'] button.btn"); page.wait_for_load_state("networkidle")
    assert "/login" not in page.url
    mode = {"m": "pass"}; polls = {"n": 0}
    def status_route(route):
        polls["n"] += 1; m = mode["m"]
        if m == "abort": return route.abort("connectionrefused")
        if m in ("502", "503", "504", "401"): return route.fulfill(status=int(m), content_type="text/html", body="<html><body>gateway</body></html>")
        if m == "newver":
            r = route.fetch(); j = r.json(); j["version"] = TARGET
            return route.fulfill(status=200, content_type="application/json", body=json.dumps(j))
        return route.continue_()
    page.route("**/about/update-status", status_route)
    bar = lambda: page.locator("#upd-bar")
    def wait_now(v, t=9000): page.wait_for_function("v => document.getElementById('upd-bar').getAttribute('aria-valuenow') === v", arg=str(v), timeout=t)
    def wait_msg(sub, t=9000): page.wait_for_function("s => document.getElementById('upd-msg').textContent.includes(s)", arg=sub, timeout=t)

    # A. idle: nothing shown, no polling
    clear(); polls["n"] = 0; page.goto("/about"); page.wait_for_timeout(3500)
    assert page.locator("#upd-tracker").is_hidden() and polls["n"] == 0, polls; ok("idle: tracker hidden and no background polling")
    assert page.locator("#upd-bar[role=progressbar]").count() == 1 and bar().get_attribute("aria-valuemin") == "0" and bar().get_attribute("aria-valuemax") == "100"; ok("progress bar is a role=progressbar with aria-valuemin/valuemax")

    # B. queued -> verifying -> backing_up -> installing (live polling every ~2s)
    clear(); put("request", {"version": TARGET, "when": int(time.time()) - 1, "requested_by": "admin", "requested_at": int(time.time()) - 1}); polls["n"] = 0
    page.goto("/about"); page.wait_for_selector("#upd-tracker:not([hidden])")
    wait_now("10"); assert "Queued" in page.inner_text("#upd-stage") and page.inner_text("#upd-pct") == "10%"; ok("queued shows 10% with the Queued label")
    assert page.locator("#upd-static").is_hidden() and page.locator("#upd-static form").is_hidden(); ok("the old static 'Install requested' line is replaced by the tracker when JS is on")
    (UD / "install-request.json").unlink()
    for stage, pct, msg in (("verifying", 25, "Re-verifying Ed25519 signature and SHA-256 checksum"), ("backing_up", 45, "Backing up current installation"), ("installing", 70, "Extracting and applying update")):
        progress(stage, pct, msg); wait_now(pct); wait_msg(msg)
        assert page.locator(f"#upd-steps li[data-s={stage}]").get_attribute("class") == "cur" and page.locator(f"#upd-steps li[data-s={stage}]").get_attribute("aria-current") == "step"
        assert page.inner_text("#upd-pct") == f"{pct}%" and page.evaluate("document.getElementById('upd-fill').style.width") == f"{pct}%"
    assert page.locator("#upd-steps li[data-s=queued]").get_attribute("class") == "done" and page.locator("#upd-steps li[data-s=verifying]").get_attribute("class") == "done"; ok("stages advance 25 -> 45 -> 70 with message, % text, aria-valuenow, checklist (done / current)")
    assert page.locator("#upd-reload").is_hidden() and page.locator("#upd-cancel").is_hidden(); ok("Reload / Cancel buttons stay hidden while an install is running")
    assert "width" in page.evaluate("getComputedStyle(document.getElementById('upd-fill')).transitionProperty"); ok("bar width animates with a CSS transition (no JS animation, no external assets)")
    page.screenshot(path=os.environ.get("E2E_SHOTS", "/tmp") + "/upd-installing.png", clip={"x": 240, "y": 0, "width": 960, "height": 900})

    # C. simulated restart: connection refused, then 502/503/504, then the new version answers
    n0 = polls["n"]
    for m in ("abort", "503", "502", "504"):
        mode["m"] = m; wait_msg("Restarting MMIT service — waiting for server to come back online")
        assert int(bar().get_attribute("aria-valuenow")) >= 90 and "err" not in page.get_attribute("#upd-tracker", "class") and page.locator("#upd-stage").inner_text().startswith("Restarting"); page.wait_for_timeout(2300)
    ok("connection refused and 502/503/504 while active -> 'Restarting MMIT service — waiting for server to come back online…' at >= 90%, no error shown")
    progress("restarting", 90, "Restarting MMIT service"); mode["m"] = "newver"
    wait_msg("100% — Updated to v" + TARGET + "!"); assert bar().get_attribute("aria-valuenow") == "100" and "ok" in page.get_attribute("#upd-tracker", "class").split() and page.locator("#upd-reload").is_visible()
    assert page.inner_text("#about-version") == TARGET; ok("server answers on the new version -> '100% — Updated to v" + TARGET + "!', green bar, Reload button, version badge refreshed")
    page.screenshot(path=os.environ.get("E2E_SHOTS", "/tmp") + "/upd-done.png", clip={"x": 240, "y": 0, "width": 960, "height": 900})
    n1 = polls["n"]; page.wait_for_timeout(4500); assert polls["n"] == n1; ok("polling stops once the update finished")
    mode["m"] = "pass"

    # D. signed-out while restarting
    clear(); progress("restarting", 90, "Restarting MMIT service"); page.goto("/about"); wait_now("90"); mode["m"] = "401"
    wait_msg("Your session ended while MMIT restarted"); assert page.locator("#upd-signin").is_visible(); ok("401 mid-restart -> clear 'sign in again' message and link (no raw error)"); mode["m"] = "pass"

    # E. failures: rolled back = amber, failed = red, exact message
    for rb, cls, label in ((True, "warn", "rolled back"), (False, "err", "failed")):
        clear(); msg = f"Upgrade failed; health check failed at step X ({label}). See install-{TARGET}.log"; progress("failed", 100, msg, rolled_back=rb)
        put("result", {"version": TARGET, "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "status": "failed", "message": "x"})
        page.goto("/about"); page.wait_for_selector("#upd-tracker:not([hidden])")
        assert cls in page.get_attribute("#upd-tracker", "class").split() and page.inner_text("#upd-msg") == msg and page.locator("#upd-reload").is_visible()
        assert (("rolled back" in page.inner_text("#upd-stage").lower()) if rb else ("failed" in page.inner_text("#upd-stage").lower()))
    ok("failure shows the exact error: amber when rolled back, red when not"); page.screenshot(path=os.environ.get("E2E_SHOTS", "/tmp") + "/upd-failed.png", clip={"x": 240, "y": 0, "width": 960, "height": 900})
    page.wait_for_timeout(3000); n2 = polls["n"]; page.wait_for_timeout(4200); assert polls["n"] == n2; ok("no polling after a failure")
    clear(); put("progress", {"version": TARGET, "stage": "completed", "percent": 100, "message": f"Updated to v{TARGET}", "updated": int(time.time())})
    page.goto("/about"); page.wait_for_selector("#upd-tracker:not([hidden])"); assert "ok" in page.get_attribute("#upd-tracker", "class").split() and f"Updated to v{TARGET}" in page.inner_text("#upd-msg"); ok("opening About right after an update shows the green finished banner")

    # F. scheduled: banner + countdown + Cancel, no spinner
    clear(); at = int(time.time()) + 3600; put("request", {"version": TARGET, "when": at, "requested_by": "admin", "requested_at": int(time.time())})
    page.goto("/about"); page.wait_for_selector("#upd-tracker:not([hidden])")
    assert "Install scheduled" in page.inner_text("#upd-stage") and page.locator("#upd-bar").is_hidden() and page.locator("#upd-cancel").is_visible() and "will install at" in page.inner_text("#upd-msg")
    a = page.inner_text("#upd-msg"); page.wait_for_timeout(2300); b = page.inner_text("#upd-msg"); assert a != b, "countdown should tick"; ok("scheduled: banner with ticking countdown and Cancel; no progress bar / animation")
    page.click("#upd-cancel button"); page.wait_for_load_state("networkidle"); assert not (UD / "install-request.json").exists() and "Scheduled install cancelled" in page.inner_text("body") and page.locator("#upd-tracker").is_hidden(); ok("Cancel removes the scheduled request and hides the tracker")

    # G. immediate busy feedback + no double submit on Check for updates (all checks run in the same JS task as the click, before the page navigates)
    clear(); posts = []
    page.on("request", lambda r: posts.append(r.url) if r.method == "POST" and r.url.endswith("/about/update-check") else None)
    page.goto("/about"); page.wait_for_selector("form[data-busy] button")
    obs = page.evaluate("""async () => {
      const f = document.querySelector('form[data-busy]'), b = f.querySelector('button'), T = document.getElementById('upd-tracker'), bar = document.getElementById('upd-bar');
      let second = null; f.addEventListener('submit', e => { second = e.defaultPrevented; });
      b.click();
      const o = {cls: T.className, hidden: T.hidden, msg: document.getElementById('upd-msg').textContent, now: bar.getAttribute('aria-valuenow'), stage: document.getElementById('upd-stage').textContent};
      f.requestSubmit();                                   // a second submit while the first is in flight
      o.secondPrevented = second;
      await new Promise(r => setTimeout(r, 0));
      o.allDisabled = [...document.querySelectorAll('#updates button')].every(x => x.disabled);
      return o;
    }""")
    assert not obs["hidden"] and "indet" in obs["cls"].split() and obs["msg"] == "Checking GitHub Releases…" and obs["now"] is None and obs["stage"] == "Checking GitHub Releases", obs
    assert obs["secondPrevented"] is True and obs["allDisabled"] is True, obs
    page.wait_for_load_state("load"); page.wait_for_timeout(500); assert len(posts) == 1, posts
    ok("clicking Check for updates shows an indeterminate bar with 'Checking GitHub Releases…' in the same instant, disables the card's buttons, and a second submit is cancelled (exactly 1 POST)")

    # H. dark theme still readable (variables, no hard-coded light colours)
    clear(); progress("installing", 70, "Extracting and applying update"); ctx.add_cookies([{"name": "theme", "value": "dark", "url": B}]); page.goto("/about"); wait_now("70")
    bg = page.evaluate("getComputedStyle(document.getElementById('upd-tracker')).backgroundColor"); assert bg != "rgb(248, 250, 252)", bg; page.screenshot(path=os.environ.get("E2E_SHOTS", "/tmp") + "/upd-dark.png", clip={"x": 240, "y": 0, "width": 960, "height": 900}); ok("dark theme uses the theme variables (tracker background " + bg + ")")
    clear(); br.close()
assert not js_errors, js_errors
assert not other_console, other_console
ok(f"zero uncaught page errors and zero console errors from the page's own code ({len(expected_net)} browser network-log lines for the deliberately simulated outage of /about/update-status)")
print("ALL UPDATE PROGRESS BROWSER PASS")
