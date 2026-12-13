"""Verified admin install flow + watched-service monitoring (unit, no server). Run: python tests/test_update_install.py"""
import json, os, sys, tempfile, pathlib
D = tempfile.mkdtemp(prefix="mmit-ui-"); os.environ.setdefault("ITOPS_DB", D + "/itops.db"); os.environ.setdefault("MMIT_TEST_DIR", D)
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
for _k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[_k] = "0"   # unit test: no background workers even under the isolated e2e harness env
import app.main  # noqa: F401  (import the app first; importing app.updates first is circular under the harness env)
from app import updates as U, meta, toolupdate as T
ROOT = pathlib.Path(__file__).resolve().parents[1]
def ok(m): print("PASS", m)
ud = pathlib.Path(D) / "updates"; ud.mkdir(parents=True, exist_ok=True)
U.updates_dir = lambda: ud
v = "99.0.0"; (ud / v).mkdir(exist_ok=True); tgz = ud / v / f"mmit-src-{v}.tar.gz"; tgz.write_bytes(b"pkg")
assert U.verified_ready() is None; ok("no verified download -> no Install button")
U.save_verified({"latest": {"version": v}, "verified": {"key_id": "k1"}}); assert U.verified_ready()["version"] == v; ok("verified download -> Install offered")
r = U.request_install(v, False, "now", None, "admin"); assert not r["ok"] and "acknowledge" in r["message"] and not (ud / "install-request.json").exists(); ok("disclaimer gate: no request without the acknowledgement")
r = U.request_install("98.0.0", True, "now", None, "admin"); assert not r["ok"]; ok("only the verified version can be requested")
tgz.write_bytes(b"tampered"); assert U.verified_ready() is None and not U.request_install(v, True, "now", None, "admin")["ok"]; ok("package changed on disk after verification -> hash mismatch, refused")
tgz.write_bytes(b"pkg")
r = U.request_install(v, True, "later", 1000, "admin", now_epoch=2000); assert not r["ok"]; ok("schedule later needs a future time")
r = U.request_install(v, True, "later", 5000, "admin", now_epoch=2000); j = json.loads((ud / "install-request.json").read_text())
assert r["ok"] and j["when"] == 5000 and j["acknowledged"] and j["sha256"] == T.sha256_file(tgz); ok("schedule later persists the request with time + hash")
assert U.install_state()["request"]["version"] == v and U.cancel_install() and U.install_state()["request"] is None; ok("scheduled install can be cancelled")
r = U.request_install(v, True, "now", None, "admin"); assert r["ok"]; U.cancel_install(); ok("install now writes a request (root helper does the install)")
svc = (ROOT / "install/server/mmit.service").read_text(); assert "User=mmit" in svc and "User=root" not in svc; ok("web app service runs as mmit, not root")
h = (ROOT / "install/server/mmit-update-apply").read_text(); assert "verify.py" in h and h.index("verify.py") < h.index("upgrade.sh\" >") and ".venv" not in h; ok("root helper copies, then re-verifies with root-owned code before upgrading")
assert "/usr/local/sbin/mmit-update-apply" in (ROOT / "install/server/mmit-update.service").read_text(); ok("helper runs from a root-owned path outside /opt/mmit")
# root verifier: good package passes, tampered hash and bad signature fail
import subprocess, base64 as b64, hashlib, shutil
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
lib = pathlib.Path(D) / "lib"; lib.mkdir(); shutil.copy(ROOT / "app/toolupdate.py", lib); shutil.copy(ROOT / "install/server/mmit-update-verify.py", lib / "verify.py")
k = Ed25519PrivateKey.generate(); (lib / "mmit-release-ed25519.pub").write_text(b64.b64encode(k.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)).decode() + "\n")
pk = pathlib.Path(D) / "pkg"; pk.mkdir(); (pk / "mmit-src-99.0.0.tar.gz").write_bytes(b"good")
sums = f"{hashlib.sha256(b'good').hexdigest()}  mmit-src-99.0.0.tar.gz\n".encode(); (pk / "SHA256SUMS").write_bytes(sums); (pk / "SHA256SUMS.sig").write_text(b64.b64encode(k.sign(sums)).decode())
run = lambda: subprocess.run([sys.executable, str(lib / "verify.py"), str(pk), "99.0.0"], capture_output=True, text=True)
assert run().returncode == 0; ok("root verifier accepts a correctly signed package")
(pk / "mmit-src-99.0.0.tar.gz").write_bytes(b"evil"); assert run().returncode == 2; ok("root verifier rejects a hash mismatch")
(pk / "mmit-src-99.0.0.tar.gz").write_bytes(b"good"); (pk / "SHA256SUMS.sig").write_text(b64.b64encode(Ed25519PrivateKey.generate().sign(sums)).decode()); assert run().returncode == 2; ok("root verifier rejects a signature from an unpinned key")
(pk / "SHA256SUMS.sig").write_text(""); assert run().returncode == 2; ok("root verifier rejects a missing signature")
assert "OnCalendar" in (ROOT / "install/server/mmit-update.timer").read_text() and "install-request.json" in (ROOT / "install/server/mmit-update.path").read_text(); ok("path/timer units only act on an admin request file")
src = (ROOT / "app/p4/siteinfo.py").read_text(); assert "def update_install" in src and src.count("_is_global_admin(u)") >= 4; ok("install routes are global-admin only")
assert U.spec().repo == os.environ.get("MMIT_UPDATE_REPO", "firehuge/network-tools"); ok("releases come from the public network-tools repo by default")
# ---- watched services
from app import db
db.init() if hasattr(db, "init") else None
from app.main import app  # noqa: F401  (creates schema)
import app.p4 as P4; P4.init13()
from app.p4 import svcmon
from app.db import q, ex
ex("INSERT INTO assets(name, ip) VALUES('WIN-UNIT','10.9.9.9')"); aid = q("SELECT id FROM assets WHERE name='WIN-UNIT'", one=True)["id"]
assert svcmon.watch_list(aid) == sorted(svcmon.DEFAULTS, key=str.lower); ok("default watch list is alphabetical")
svcmon.record(aid, [{"name": "W3SVC", "display": "World Wide Web Publishing Service", "status": "running", "start_type": "Automatic"},
                    {"name": "Spooler", "display": "Print Spooler", "status": "stopped", "start_type": "Disabled"}], "WIN-UNIT")
assert not q("SELECT 1 FROM alerts WHERE asset_id=? AND kind='SERVICE_STOPPED'", (aid,)); ok("disabled stopped service does not alert")
svcmon.record(aid, [{"name": "W3SVC", "display": "World Wide Web Publishing Service", "status": "stopped", "start_type": "Automatic"}], "WIN-UNIT")
a = q("SELECT * FROM alerts WHERE asset_id=? AND kind='SERVICE_STOPPED'", (aid,)); assert len(a) == 1 and "Start-Service W3SVC" in a[0]["message"] and a[0]["resolved_ts"] is None; ok("stopped service fires one actionable alert")
svcmon.record(aid, [{"name": "W3SVC", "status": "stopped", "start_type": "Automatic"}], "WIN-UNIT"); assert len(q("SELECT 1 FROM alerts WHERE asset_id=? AND kind='SERVICE_STOPPED'", (aid,))) == 1; ok("no duplicate alert while still stopped")
svcmon.record(aid, [{"name": "W3SVC", "display": "World Wide Web Publishing Service", "status": "running", "start_type": "Automatic"}], "WIN-UNIT")
assert q("SELECT resolved_ts FROM alerts WHERE id=?", (a[0]["id"],), one=True)["resolved_ts"] and q("SELECT 1 FROM alerts WHERE asset_id=? AND kind='SERVICE_RECOVERED'", (aid,)); ok("recovery auto-resolves the alert")
rows = svcmon.rows(aid); assert [r["display"] for r in rows] == sorted([r["display"] for r in rows], key=str.lower) and rows[1]["label"] == "Running"; ok("asset page rows alphabetical with plain-English badges")
assert svcmon.record(aid, [{"name": "bad;name", "status": "running"}]) == 0; ok("invalid service names ignored")
ps = (ROOT / "agent/mmit-agent.ps1").read_text(); assert "$Version = \"2.4.2\"" in ps and "Get-Service" in ps and "watch_services" in ps; ok("Windows agent 2.4.2 reports watched services")
print("ALL UPDATE INSTALL + SVCMON PASS")
