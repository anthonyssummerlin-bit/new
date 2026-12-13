"""live install status for About > Check for updates (unit + TestClient, no network, synthetic data only).
Covers /about/update-status (auth + JSON shape), every stage the root helper reports, scheduled / queued / stalled / failed / rolled back,
malformed or missing state files, the root helper + upgrade.sh progress writers, and the tracker markup (progressbar, no external assets)."""
import json, os, pathlib, re, shutil, subprocess, sys, tempfile, base64 as b64, hashlib
D = tempfile.mkdtemp(prefix="mmit-us-"); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = pathlib.Path(__file__).resolve().parent.parent; sys.path.insert(0, str(ROOT))
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw
from app import updates as U, meta
def ok(m): print("PASS", m)

ud = pathlib.Path(D) / "updates"; ud.mkdir(parents=True, exist_ok=True)
U.updates_dir = lambda: ud
def put(name, obj):
    (ud / f"install-{name}.json").write_text(obj if isinstance(obj, str) else json.dumps(obj))
def clear():
    for f in ud.glob("install-*.json"): f.unlink()
NOW = 1_800_000_000
cur = meta.APP_VERSION

# ---- nothing on disk
clear(); s = U.install_status(NOW)
assert s["stage"] == "idle" and s["percent"] == 0 and not s["active"] and s["version"] == cur and s["request"] is None and s["result"] is None
assert {"version", "stage", "percent", "message", "target_version", "scheduled_for", "request", "result", "updated_at"} <= set(s)
ok("no state files -> idle, all documented fields present")

# ---- queued (install now) and scheduled
put("request", {"version": "9.9.9", "sha256": "ab" * 32, "when": NOW - 3, "requested_by": "admin", "requested_at": NOW - 3, "acknowledged": True})
s = U.install_status(NOW); assert s["stage"] == "queued" and s["percent"] == 10 and s["active"] and not s["scheduled"] and s["target_version"] == "9.9.9" and s["scheduled_for"] is None
assert "Waiting for the upgrade service" in s["message"] and "sha256" not in s["request"]; ok("install now -> queued 10%, request hash not exposed")
put("request", {"version": "9.9.9", "when": NOW + 3600, "requested_by": "admin", "requested_at": NOW - 3})
s = U.install_status(NOW); assert s["stage"] == "queued" and s["scheduled"] and s["scheduled_for"] == NOW + 3600 and s["active"]; ok("schedule later -> scheduled_for set, still queued")

# ---- every progress stage (no request file: the helper has consumed it)
clear()
for stage, pct in (("verifying", 25), ("backing_up", 45), ("installing", 70), ("restarting", 90)):
    put("progress", {"version": "9.9.9", "stage": stage, "percent": pct, "message": f"m-{stage}", "updated": NOW - 5})
    put("result", {"version": "9.9.9", "ts": "2026-12-13T01:00:00Z", "status": "running", "message": "x"})
    s = U.install_status(NOW); assert (s["stage"], s["percent"], s["message"], s["active"], s["target_version"]) == (stage, pct, f"m-{stage}", True, "9.9.9"), s
    assert s["updated_at"] == NOW - 5 and s["result"]["status"] == "running"
ok("verifying 25 / backing_up 45 / installing 70 / restarting 90 reported with message and target")
put("progress", {"version": "9.9.9", "stage": "installing", "updated": NOW - 5}); s = U.install_status(NOW); assert s["percent"] == 70 and "Extracting" in s["message"]; ok("missing percent / message fall back to the stage defaults")
put("progress", {"version": "9.9.9", "stage": "installing", "percent": 5000, "updated": NOW}); assert U.install_status(NOW)["percent"] == 100; put("progress", {"version": "9.9.9", "stage": "installing", "percent": -4, "updated": NOW}); assert U.install_status(NOW)["percent"] == 0; ok("percent clamped to 0-100")
put("progress", {"version": "9.9.9", "stage": "restarting", "percent": 90, "updated": NOW - U.STALL_SECONDS - 5}); s = U.install_status(NOW)
assert s["stage"] == "failed" and not s["active"] and "stopped reporting" in s["message"]; ok("an active stage that stops updating is reported as failed (stalled), not spinning forever")
put("progress", {"version": "9.9.9", "stage": "completed", "percent": 100, "message": "Updated to v9.9.9", "updated": NOW}); put("result", {"version": "9.9.9", "ts": "2026-12-13T01:03:00Z", "status": "installed", "message": "ok"})
s = U.install_status(NOW); assert s["stage"] == "completed" and s["percent"] == 100 and not s["active"] and s["message"] == "Updated to v9.9.9" and s["result"]["status"] == "installed"; ok("completed -> 100%")
put("progress", {"version": "9.9.9", "stage": "failed", "percent": 100, "message": "rolled back", "rolled_back": True, "updated": NOW}); put("result", {"version": "9.9.9", "status": "failed", "ts": "2026-12-13T01:03:00Z", "message": "m"})
s = U.install_status(NOW); assert s["stage"] == "failed" and s["rolled_back"] is True and s["message"] == "rolled back" and not s["active"]; ok("failed after rollback -> rolled_back flag + exact message")
put("progress", {"version": "9.9.9", "stage": "failed", "updated": NOW, "rolled_back": False}); assert U.install_status(NOW)["rolled_back"] is False; ok("failed without rollback is not marked rolled back")

# ---- older helper (result file only) and refused results
clear(); put("result", {"version": "9.9.9", "ts": "2026-12-13T01:00:00Z", "status": "running", "message": "x"}); s = U.install_status(U._iso_epoch("2026-12-13T01:00:30Z"))
assert s["stage"] == "installing" and s["active"] and s["target_version"] == "9.9.9"; ok("older helper (only install-result.json running) still shows an active install")
put("result", {"version": "9.9.9", "ts": "2026-12-13T01:00:00Z", "status": "installed", "message": "MMIT 9.9.9 installed"}); s = U.install_status(NOW); assert s["stage"] == "completed" and s["percent"] == 100 and not s["active"]; ok("older helper: installed -> completed")
put("result", {"version": "9.9.9", "ts": "2026-12-13T01:00:00Z", "status": "refused", "message": "signature or SHA-256 check failed"}); s = U.install_status(NOW); assert s["stage"] == "failed" and "signature" in s["message"]; ok("refused result -> failed with its message")

# ---- malformed / hostile state never raises
for bad in ("", "{", "null", "[]", "12", '"x"', '{"stage": 5}', '{"stage": "nope"}', '{"stage": ["installing"], "percent": "x"}', json.dumps({"version": "9.9.9", "stage": "installing", "percent": "abc", "updated": "later", "message": "m" * 5000})):
    clear(); put("progress", bad); put("result", bad); put("request", bad)
    s = U.install_status(NOW); assert isinstance(s["percent"], int) and 0 <= s["percent"] <= 100 and len(s["message"]) <= 400 and s["stage"] in ("idle",) + tuple(U.STAGES) + ("installing",), (bad, s)
clear(); put("request", {"version": "9.9.9", "when": "soon", "requested_at": None}); s = U.install_status(NOW); assert s["stage"] == "queued" and not s["scheduled"]; ok("malformed / wrong-typed / oversized state files never raise and always give a sane status")
(ud / "install-request.json").unlink(); (ud / "install-progress.json").write_bytes(b"\xff\xfe\x00"); assert U.install_status(NOW)["stage"] == "idle"; ok("binary garbage in the progress file -> idle")
shutil.rmtree(ud); assert U.install_status(NOW)["stage"] == "idle"; ud.mkdir(); ok("missing updates folder -> idle")
clear(); put("request", {"version": "9.9.9", "when": NOW + 100, "requested_at": NOW}); put("progress", {"version": "8.8.8", "stage": "completed", "percent": 100, "updated": NOW - 9999})
s = U.install_status(NOW); assert s["stage"] == "queued" and s["target_version"] == "9.9.9"; ok("a pending request wins over an older finished progress record")

# ---- endpoint auth + JSON
clear()
with TestClient(app) as c:
    ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES('padm',?,'A','a@x.invalid','Admin',1)", (hashpw("Pw-12345678!x"),))
    ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES('ro1',?,'R','r@x.invalid','',0)", (hashpw("Pw-12345678!x"),))
    def login(cl, un):
        t = cl.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', t)
        cl.post("/login", data={"username": un, "password": "Pw-12345678!x", **({"csrf_token": m.group(1)} if m else {})})
    anon = c.get("/about/update-status"); assert anon.status_code == 401 and anon.json()["error"] == "login" and "no-store" in anon.headers["cache-control"]; ok("signed-out request -> 401 JSON (no redirect to an HTML page the poller cannot parse)")
    with TestClient(app) as ro:
        login(ro, "ro1"); r = ro.get("/about/update-status"); assert r.status_code == 403 and r.json()["error"] == "forbidden"; assert "upd-tracker" not in ro.get("/about").text; ok("non-admin -> 403 and no tracker on /about")
    with TestClient(app) as a:
        login(a, "padm")
        r = a.get("/about/update-status"); j = r.json(); assert r.status_code == 200 and j["stage"] == "idle" and j["version"] == cur and "no-store" in r.headers["cache-control"]; ok("admin -> 200 JSON, never cached")
        put("progress", {"version": "9.9.9", "stage": "backing_up", "percent": 45, "message": "Backing up current installation", "updated": int(__import__("time").time())})
        j = a.get("/about/update-status").json(); assert j["stage"] == "backing_up" and j["percent"] == 45 and j["target_version"] == "9.9.9" and j["active"]; ok("endpoint reflects the helper's progress file live")
        page = a.get("/about").text
        for needle in ('id="upd-tracker"', 'role="progressbar"', 'aria-valuemin="0"', 'aria-valuemax="100"', 'aria-valuenow', "/about/update-status", "Restarting MMIT service — waiting for server to come back online", "Checking GitHub Releases", "transition:width", "prefers-reduced-motion"):
            assert needle in page, needle
        assert '"stage": "backing_up"' in page or '"stage":"backing_up"' in page; card = page[page.index('id="updates"'):page.index('id="supported"')]; assert not re.search(r"<(script|link)[^>]+(src|href)=.https?://", card) and "@import" not in card and "cdn" not in card.lower(); ok("About renders the progress bar, roles, restart message and busy messages with no external script/CSS")
        tsrc = (ROOT / "app/templates/about.html").read_text(); assert page.count("<script") == page.count("</script>") and tsrc.count("<script") == tsrc.count("</script>") and "<\\/script" not in tsrc; assert page.count('data-busy=') >= 1 and tsrc.count('data-busy=') == 3 and "Downloading &amp; verifying SHA-256 + Ed25519 signature" in tsrc; ok("Check for updates / Download and verify forms carry the busy message")

# ---- root helper + upgrade.sh progress writers (real scripts, stub package)
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
def run_helper(upgrade_ok, tag):
    W = pathlib.Path(tempfile.mkdtemp(prefix="mmit-hp-")); upd = W / "updates"; lib = W / "lib"; upd.mkdir(); lib.mkdir()
    shutil.copy(ROOT / "app/toolupdate.py", lib); shutil.copy(ROOT / "install/server/mmit-update-verify.py", lib / "verify.py")
    k = Ed25519PrivateKey.generate(); (lib / "mmit-release-ed25519.pub").write_text(b64.b64encode(k.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)).decode() + "\n")
    v = "99.1.0"; src = W / "mk" / f"mmit-src-{v}" / "install/server"; src.mkdir(parents=True)
    # stub upgrade.sh: reuse the REAL progress() function from install/server/upgrade.sh, then succeed or fail with a rollback line
    fn = re.search(r"^progress\(\) \{.*?^\}", (ROOT / "install/server/upgrade.sh").read_text(), re.S | re.M).group(0)
    (src / "upgrade.sh").write_text("#!/usr/bin/env bash\nNEW_VER=" + v + "\n" + fn + '\nprogress backing_up 45 "b"\nprogress installing 70 "i"\nprogress restarting 90 "r"\n'
                                    + ("exit 0\n" if upgrade_ok else 'echo "[upgrade x] ROLLBACK: health check failed"; exit 1\n'))
    pkg = upd / v; pkg.mkdir(); tgz = pkg / f"mmit-src-{v}.tar.gz"
    subprocess.run(["tar", "-czf", str(tgz), "-C", str(W / "mk"), f"mmit-src-{v}"], check=True)
    sums = f"{hashlib.sha256(tgz.read_bytes()).hexdigest()}  mmit-src-{v}.tar.gz\n".encode(); (pkg / "SHA256SUMS").write_bytes(sums); (pkg / "SHA256SUMS.sig").write_text(b64.b64encode(k.sign(sums)).decode())
    (upd / "install-request.json").write_text(json.dumps({"version": v, "when": 0, "requested_by": "t", "requested_at": 1}))
    p = subprocess.run(["sh", str(ROOT / "install/server/mmit-update-apply")], env={**os.environ, "MMIT_UPDATE_DATA": str(upd), "MMIT_UPDATE_LIB": str(lib)}, capture_output=True, text=True)
    return p, upd, v
p, upd, v = run_helper(True, "ok"); assert p.returncode == 0, p.stderr
prog = json.loads((upd / "install-progress.json").read_text()); res = json.loads((upd / "install-result.json").read_text())
assert prog["stage"] == "completed" and prog["percent"] == 100 and prog["message"] == f"Updated to v{v}" and res["status"] == "installed" and not (upd / "install-request.json").exists() and not list(upd.glob("*.tmp")); ok("root helper: success writes progress completed 100 + result installed, request consumed, no temp files left")
ud2 = upd; U.updates_dir = lambda: ud2; s = U.install_status(); assert s["stage"] == "completed" and s["target_version"] == v and s["result"]["status"] == "installed"; ok("status endpoint logic reads the real helper output")
p, upd, v = run_helper(False, "fail"); assert p.returncode == 0, p.stderr
prog = json.loads((upd / "install-progress.json").read_text()); res = json.loads((upd / "install-result.json").read_text())
assert prog["stage"] == "failed" and prog["rolled_back"] is True and "rolled back" in prog["message"] and res["status"] == "failed"; ok("root helper: failed upgrade with ROLLBACK in the log -> failed + rolled_back true")
h = (ROOT / "install/server/mmit-update-apply").read_text(); sh = (ROOT / "install/server/upgrade.sh").read_text()
assert "set -C" in h and "MMIT_PROGRESS_FILE=\"$PRG\"" in h and h.index("verifying 25") < h.index("verify.py"); ok("helper writes progress atomically (O_EXCL temp + rename) and reports verifying before the root re-verify")
for st in ("backing_up 45", "installing 70", "restarting 90"): assert f"progress {st}" in sh
assert sh.index('progress backing_up 45') < sh.index('sqlite3 "$APP/data/itops.db" ".backup') < sh.index('progress installing 70') < sh.index('log "stop mmit"') < sh.index('progress restarting 90') < sh.index('\nsystemctl start mmit'); ok("upgrade.sh reports backing_up, installing and restarting at the right milestones")
svc = (ROOT / "install/server/mmit.service").read_text(); assert "User=mmit" in svc and "User=root" not in svc
src = (ROOT / "app/p4/siteinfo.py").read_text(); assert "def update_status" in src and "Global administrator only" in src; ok("web app stays non-root and only reads the progress record")
print("ALL UPDATE STATUS PASS")
