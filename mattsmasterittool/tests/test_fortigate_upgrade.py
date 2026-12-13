"""FortiGate (FortiOS) live REST API pre-flight + gated upgrade / downgrade in Network patching (app/p4/fortigate_upgrade.py)
against a LOCAL fake FortiOS REST API (real HTTP on 127.0.0.1, ephemeral ports; no lab or internet calls): version / path helpers,
read-only pre-flight (standalone, HA synced, HA out-of-sync blocker, multi-hop warning), gated upgrade (backup SHA-256, image load,
recovery poll, verify, CMDB), gated downgrade (typed DOWNGRADE), upload source, CSRF, RBAC, tenancy, wrong vendor and token secrecy
(Bearer header only; never in query strings, logs, HTML, JSON or DB rows)."""
import os, sys, tempfile, re, json, base64, hashlib, logging, threading
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlsplit, parse_qs
D = tempfile.mkdtemp(prefix="rs149-"); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, q, now
from app import scanner
from app.p4 import netpatch as N
from app.p4 import fortigate_upgrade as FU
def ok(m): print("PASS", m)

LOGS = []
class _Cap(logging.Handler):
    def emit(self, r):
        try: LOGS.append(r.getMessage())
        except Exception: pass
logging.getLogger().addHandler(_Cap()); logging.getLogger().setLevel(logging.DEBUG)

# ---------------------------------------------------------------- pure helpers
V = FU.FgtVer.parse
assert V("v7.4.5") == V("7.4.5") and V("FortiOS v7.2.10 build1706") > V("7.2.8") and V("7.2.10").build == 0 and V("v7.2.10,build1706").build == 1706
assert V("7.10.0") > V("7.4.9") and str(V("v7.0.12")) == "7.0.12" and FU.FgtVer.maybe("junk") is None
p = FU.plan_path("7.2.8", "7.2.10"); assert p["direction"] == "upgrade" and [h["version"] for h in p["hops"]] == ["7.2.10"] and not p["errors"] and not p["multi_hop"]
p = FU.plan_path("7.2.8", "7.4.5"); assert not p["multi_hop"] and not p["errors"]                              # adjacent train
p = FU.plan_path("7.0.12", "7.4.5"); assert p["multi_hop"] and p["errors"] and "7.2" in p["errors"][0]          # skips 7.2, no FortiGuard path
p = FU.plan_path("7.0.12", "7.4.5", ack_multihop=True); assert not p["errors"] and [h["version"] for h in p["hops"]] == ["7.4.5"] and "ACKNOWLEDGED" in p["warnings"][0]
av = [{"version": "v7.2.9", "id": "IMG729"}, {"version": "v7.2.10", "id": "IMG7210"}, {"version": "v7.4.5", "id": "IMG745"}]
p = FU.plan_path("7.0.12", "7.4.5", av); assert not p["errors"] and [(h["version"], h["image_id"]) for h in p["hops"]] == [("7.2.10", "IMG7210"), ("7.4.5", "IMG745")]
assert "FortiGuard upgrade path" in p["warnings"][0]
p = FU.plan_path("7.0.12", "7.4.5", av, source="upload"); assert p["errors"]                                      # upload = one hop: needs ack
assert FU.plan_path("7.2.8", "7.6.1", av)["errors"]                                                               # target not offered
p = FU.plan_path("7.4.5", "7.2.8"); assert p["direction"] == "downgrade" and [h["version"] for h in p["hops"]] == ["7.2.8"] and any("syntax" in w for w in p["warnings"])
assert FU.plan_path("7.2.8", "7.2.8")["errors"] and FU.plan_path("x", "7.2.8")["errors"]
assert "secondary / passive members first" in " ".join(FU.advisories("upgrade", "a-p", True))
assert FU.ha_summary({"results": {"mode": "standalone"}}, {"results": []}, None)["in_sync"] is True
hs = FU.ha_summary({"results": {"mode": "a-p", "uninterruptible-upgrade": "enable"}}, {"results": [{"serial_no": "A"}, {"serial_no": "B"}]},
                   {"results": [{"checksum": {"global": "1"}}, {"checksum": {"global": "2"}}]}); assert hs["in_sync"] is False and hs["mode"] == "a-p"
ok("FortiOS version parsing (v-prefix, build), path: same train, adjacent train, multi-train blocker / acknowledgement / FortiGuard hops, downgrade warnings, HA summary")

# ---------------------------------------------------------------- local fake FortiOS REST API
TOKEN = "fgt-test-token-" + "Q2hhbmdlTWVQbGVhc2U" * 2
CFG_SECRET = "ENC-SECRET-CONFIG-VALUE-0123456789"
class Fake:
    def __init__(s, name, ver, avail, ha="standalone", sync=True, serial="FGT61ETK00000000"):
        s.name, s.ver, s.avail, s.ha, s.sync, s.serial = name, ver, list(avail), ha, sync, serial
        s.down, s.calls, s.upgrades, s.violations, s.cpu, s.mem, s.cfg_get = 0, [], [], [], 7, 41, True
        s.fw_forbidden = False   # unlicensed FortiGate whose FortiGuard firmware query is refused
    def image(self, ident):
        for v in self.avail:
            if ident in ("IMG" + v.replace(".", ""), "v" + v): return v
def mk_handler(dev):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def _send(self, code, obj=None, raw=None):
            body = raw if raw is not None else json.dumps(obj).encode()
            self.send_response(code); self.send_header("Content-Type", "application/json" if raw is None else "application/octet-stream")
            self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
        def _route(self, method):
            u = urlsplit(self.path); qs = parse_qs(u.query)
            dev.calls.append((method, u.path, u.query, self.headers.get("Authorization")))
            if "access_token" in qs: dev.violations.append(self.path); return self._send(400, {"status": "error"})
            if self.headers.get("Authorization") != f"Bearer {TOKEN}": return self._send(401, {"status": "error"})
            n = int(self.headers.get("Content-Length") or 0); body = json.loads(self.rfile.read(n) or b"{}") if n else {}
            ok_ = lambda r, **kw: self._send(200, {"http_status": 200, "status": "success", "results": r, **kw})
            if u.path == "/api/v2/monitor/system/status":
                if dev.down: dev.down -= 1; return self._send(503, {"status": "error"})
                return ok_({"model_name": "FortiGate", "model_number": "61E", "model": "FGT61E", "hostname": dev.name}, serial=dev.serial, version="v" + dev.ver, build=1639)
            if dev.down: return self._send(503, {"status": "error"})
            if u.path == "/api/v2/monitor/system/firmware":
                if dev.fw_forbidden: return self._send(403, {"status": "error", "http_status": 403})
                return ok_({"current": {"version": "v" + dev.ver}, "available": [{"id": "IMG" + v.replace(".", ""), "version": "v" + v} for v in dev.avail]})
            if u.path == "/api/v2/cmdb/system/ha":
                return ok_({"mode": dev.ha, "uninterruptible-upgrade": "enable"})
            if u.path == "/api/v2/monitor/system/ha-peer":
                return ok_([] if dev.ha == "standalone" else [{"serial_no": dev.serial, "hostname": dev.name, "priority": 200}, {"serial_no": dev.serial[:-1] + "1", "hostname": dev.name + "-b", "priority": 100}])
            if u.path == "/api/v2/monitor/system/ha-checksums":
                return ok_([{"serial_no": dev.serial, "checksum": {"global": "aa", "root": "bb"}}, {"serial_no": dev.serial[:-1] + "1", "checksum": {"global": "aa" if dev.sync else "zz", "root": "bb"}}])
            if u.path == "/api/v2/monitor/system/resource/usage":
                return ok_({"cpu": [{"current": dev.cpu}], "mem": [{"current": dev.mem}]})
            if u.path == "/api/v2/monitor/system/config/backup":
                if method == "GET" and not dev.cfg_get: return self._send(405, {"status": "error"})
                assert (qs.get("scope") == ["global"]) or body.get("scope") == "global"
                return self._send(200, raw=(f"#config-version=FGT61E-{dev.ver}\nconfig system admin\n edit admin\n set password {CFG_SECRET}\n next\nend\n").encode())
            if u.path == "/api/v2/monitor/system/firmware/upgrade" and method == "POST":
                dev.upgrades.append({k: (v if k != "file_content" else "<%d b64 chars>" % len(v)) for k, v in body.items()})
                if body.get("source") == "fortiguard": v = dev.image(body.get("filename") or "")
                elif body.get("source") == "upload": v = (re.search(rb"FAKEFW (\S+)", base64.b64decode(body.get("file_content") or "")) or [None, b""])[1].decode() or None
                else: v = None
                if not v: return ok_({"status": "error"}, **{"status": "error", "error": -1})
                dev.ver, dev.down = v, 2
                return ok_({"status": "success"})
            return self._send(404, {"status": "error"})
        def do_GET(self): self._route("GET")
        def do_POST(self): self._route("POST")
    return H
SERVERS = []
def serve(dev):
    s = ThreadingHTTPServer(("127.0.0.1", 0), mk_handler(dev)); threading.Thread(target=s.serve_forever, daemon=True).start(); SERVERS.append(s); return s.server_address[1]
FU.SCHEME = "http"; FU.RUN_SYNC = True; FU.POLL_S = 0; FU.POLLS = 8

with TestClient(app, raise_server_exceptions=True) as c:
    org = {}
    for n in ("Org A", "Org B"):
        ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", (n, None, now())); org[n] = q("SELECT id FROM orgs WHERE name=?", (n,), one=True)["id"]
    A, B = org["Org A"], org["Org B"]
    for un, grp, pa, role, o in (("padm", "Admin,Network", 1, "", A), ("neteng", "Network", 0, "operator", A), ("netro", "Network", 0, "readonly", A),
                                 ("aud", "Auditor", 0, "operator", A), ("netb", "Network", 0, "operator", B)):
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", (un, hashpw("Pw-12345678!x"), un, un + "@x.invalid", grp, pa))
        if not pa: ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", (un, o, role))
    DEVS = {}
    def mk(name, ver, avail, org_id, **kw):
        d = Fake(name, ver, avail, **kw); port = serve(d)
        aid = ex("INSERT INTO assets(name,type,vendor,model,os_version,serial,ip,org_id) VALUES(?,?,?,?,?,?,?,?)",
                 (name, "Firewall", "Fortinet", "FortiGate 61E", f"FortiOS v{ver} build1639", d.serial, "198.51.100.%d" % (len(DEVS) + 10), org_id))
        ex("INSERT INTO device_creds(asset_id,method,vendor,host,port,creds_enc,verify_tls,enabled) VALUES(?,?,?,?,?,?,?,?)", (aid, "api", "fortinet", "127.0.0.1", port, scanner._enc({"api_token": TOKEN}), 1, 1))
        DEVS[aid] = d; return aid
    AV = ["7.2.8", "7.2.9", "7.2.10", "7.4.5"]
    SOLO = mk("fgt-solo", "7.2.8", AV, A)
    HAOK = mk("fgt-ha-ok", "7.2.8", AV, A, ha="a-p", sync=True)
    HABAD = mk("fgt-ha-bad", "7.2.8", AV, A, ha="a-p", sync=False)
    OLD = mk("fgt-old", "7.0.12", ["7.0.12", "7.2.10", "7.4.5"], A)
    UPL = mk("fgt-upload", "7.2.8", [], A)
    BDEV = mk("fgt-orgb", "7.2.8", AV, B)
    PA = ex("INSERT INTO assets(name,type,vendor,model,os_version,ip,org_id) VALUES(?,?,?,?,?,?,?)", ("pa-fw", "Firewall", "Palo Alto Networks", "PA-VM", "PAN-OS 11.1.4", "198.51.100.90", A))

    def login(un):
        c.cookies.clear(); t = c.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', t)
        c.post("/login", data={"username": un, "password": "Pw-12345678!x", **({"csrf_token": m.group(1)} if m else {})})
    tok = lambda: (re.search(r'name="csrf-token" content="([^"]+)"', c.get("/netpatch").text) or [None, ""])[1]
    P = lambda path, data, files=None: c.post(path, data={**data, "csrf_token": tok()}, files=files, follow_redirects=False)
    msg = lambda r: __import__("urllib.parse").parse.unquote(r.headers.get("location", ""))
    E = lambda pid: q("SELECT * FROM fortigate_patch_exec WHERE plan_id=?", (pid,), one=True) or {}
    def plan(aid, target):
        r = P("/netpatch/plans/new", {"asset_id": str(aid), "target_version": target}); assert r.status_code == 303, r.status_code
        return q("SELECT id FROM network_patch_plans WHERE asset_id=? ORDER BY id DESC", (aid,), one=True)["id"]
    def approve(pid):
        P(f"/netpatch/plans/{pid}/transition", {"action": "approve"})
        pre, _ = N.checklist("fortigate"); P(f"/netpatch/plans/{pid}/checks", {"pre_" + k: "1" for k, _t in pre})
    status = lambda pid: q("SELECT status FROM network_patch_plans WHERE id=?", (pid,), one=True)["status"]
    osv = lambda aid: q("SELECT os_version FROM assets WHERE id=?", (aid,), one=True)["os_version"]
    changes = lambda d: [x for x in d.calls if x[0] == "POST" and x[1] != "/api/v2/monitor/system/config/backup"]

    login("padm")
    # ------------------------------------------------ 1. read-only pre-flight
    S1 = plan(SOLO, "7.4.5"); assert status(S1) == "planned"
    r = P(f"/netpatch/plans/{S1}/fortigate/preflight", {"vdom": "root"}); assert "pre-flight passed" in msg(r), msg(r)
    e = E(S1); pf = json.loads(e["preflight_json"])
    assert e["status"] == "preflight_ok" and e["direction"] == "upgrade" and e["tls_verify"] == 1 and e["vdom"] == "root" and pf["ok"]
    assert pf["device"]["hostname"] == "fgt-solo" and pf["device"]["serial"] == DEVS[SOLO].serial and pf["device"]["version"] == "7.2.8" and pf["ha"]["mode"] == "standalone"
    assert len(pf["backup"]["sha256"]) == 64 and pf["backup"]["bytes"] > 16 and pf["firmware"]["target_available"] and pf["resources"]["mem"] == 41
    assert not changes(DEVS[SOLO]) and DEVS[SOLO].ver == "7.2.8" and not DEVS[SOLO].upgrades                    # read-only
    paths = {x[1] for x in DEVS[SOLO].calls}
    assert {"/api/v2/monitor/system/status", "/api/v2/monitor/system/firmware", "/api/v2/monitor/system/ha-peer", "/api/v2/monitor/system/resource/usage", "/api/v2/monitor/system/config/backup"} <= paths
    assert any("vdom=root" in x[2] for x in DEVS[SOLO].calls)
    r = P(f"/netpatch/plans/{S1}/fortigate/preflight", {"vdom": "root", "insecure_tls": "1"}); assert E(S1)["tls_verify"] == 0       # explicit lab opt-in
    P(f"/netpatch/plans/{S1}/fortigate/preflight", {"vdom": "root"}); assert E(S1)["tls_verify"] == 1
    H1 = plan(HAOK, "7.2.10"); r = P(f"/netpatch/plans/{H1}/fortigate/preflight", {}); assert "passed" in msg(r), msg(r)
    hp = json.loads(E(H1)["preflight_json"]); assert hp["ha"]["mode"] == "a-p" and hp["ha"]["in_sync"] is True and hp["ha"]["members"] == 2
    assert any("secondary / passive" in x for x in json.loads(E(H1)["path_json"])["advisories"])
    H2 = plan(HABAD, "7.2.10"); r = P(f"/netpatch/plans/{H2}/fortigate/preflight", {}); assert "FAILED" in msg(r) and "OUT OF SYNC" in msg(r), msg(r)
    assert E(H2)["status"] == "preflight_failed"
    M1 = plan(OLD, "7.4.5"); r = P(f"/netpatch/plans/{M1}/fortigate/preflight", {}); assert "passed" in msg(r), msg(r)
    mp = json.loads(E(M1)["path_json"]); assert mp["multi_hop"] and [h["version"] for h in mp["hops"]] == ["7.2.10", "7.4.5"] and "FortiGuard upgrade path" in mp["warnings"][0]
    DEVS[OLD].avail = ["7.0.12", "7.4.5"]
    r = P(f"/netpatch/plans/{M1}/fortigate/preflight", {}); assert "FAILED" in msg(r) and "Multi-train jump" in msg(r), msg(r)
    r = P(f"/netpatch/plans/{M1}/fortigate/preflight", {"ack_multihop": "1"}); assert "passed" in msg(r) and E(M1)["ack_multihop"] == 1
    DEVS[OLD].avail = ["7.0.12", "7.2.10", "7.4.5"]
    ok("read-only pre-flight: standalone (status, firmware, HA, resources, hashed backup, vdom, TLS opt-in), HA a-p synced, HA out-of-sync blocker, multi-hop FortiGuard path / blocker / acknowledgement; no change calls")

    # ------------------------------------------------ 2. gated upgrade
    r = P(f"/netpatch/plans/{S1}/fortigate/execute", {"confirm": "UPGRADE"}); assert "must be approved" in msg(r)
    P(f"/netpatch/plans/{S1}/transition", {"action": "approve"})
    r = P(f"/netpatch/plans/{S1}/fortigate/execute", {"confirm": "UPGRADE"}); assert "checklist" in msg(r), msg(r)
    approve(S1)
    for bad in ("", "upgrade", "DOWNGRADE", "yes"):
        r = P(f"/netpatch/plans/{S1}/fortigate/execute", {"confirm": bad}); assert "Type UPGRADE" in msg(r), (bad, msg(r))
    assert not DEVS[SOLO].upgrades
    r = P(f"/netpatch/plans/{S1}/fortigate/execute", {"confirm": "UPGRADE"}); assert "finished" in msg(r), msg(r)
    e = E(S1); ev = json.loads(e["evidence_json"]); steps = json.loads(e["steps_json"])
    assert e["status"] == "completed" and DEVS[SOLO].ver == "7.4.5" and osv(SOLO) == "FortiOS v7.4.5 build1639", osv(SOLO)
    assert DEVS[SOLO].upgrades == [{"source": "fortiguard", "filename": "IMG745"}]
    assert len(ev["backup"]["sha256"]) == 64 and ev["backup"]["ts"] and ev["verified"]["version"] == "7.4.5"
    assert [s["kind"] for s in steps] == ["preflight", "backup", "upgrade", "verify_online", "completed"] and all(s["status"] == "ok" for s in steps)
    assert q("SELECT current_version FROM network_patch_plans WHERE id=?", (S1,), one=True)["current_version"] == "7.4.5" and status(S1) == "in_progress"
    log = " | ".join(x["action"] for x in q("SELECT action FROM network_patch_audit WHERE plan_id=?", (S1,)))
    assert "FortiOS read-only pre-flight" in log and "step backup" in log and "step upgrade 7.4.5" in log and "completed and verified" in log and "refused (confirm)" in log
    assert q("SELECT 1 FROM audit WHERE action LIKE ?", (f"%plan #{S1} FortiOS upgrade completed%",), one=True)
    # multi-hop execution follows the FortiGuard path (two image loads, two recovery polls)
    approve(M1); P(f"/netpatch/plans/{M1}/fortigate/preflight", {})
    r = P(f"/netpatch/plans/{M1}/fortigate/execute", {"confirm": "UPGRADE"}); assert "finished" in msg(r), msg(r)
    assert [u_["filename"] for u_ in DEVS[OLD].upgrades] == ["IMG7210", "IMG745"] and DEVS[OLD].ver == "7.4.5" and osv(OLD) == "FortiOS v7.4.5 build1639"
    # HA synced cluster upgrade; then a cluster that drops out of sync after the pre-flight aborts before any change
    approve(H1); P(f"/netpatch/plans/{H1}/fortigate/preflight", {})
    DEVS[HAOK].sync = False
    r = P(f"/netpatch/plans/{H1}/fortigate/execute", {"confirm": "UPGRADE"})
    assert E(H1)["status"] == "failed" and "OUT OF SYNC" in E(H1)["error"] and not DEVS[HAOK].upgrades and osv(HAOK).endswith("7.2.8 build1639")
    r = P(f"/netpatch/plans/{H1}/fortigate/execute", {"confirm": "UPGRADE"}); assert "pre-flight" in msg(r)            # failed run needs a fresh pre-flight
    DEVS[HAOK].sync = True; P(f"/netpatch/plans/{H1}/fortigate/preflight", {})
    DEVS[HAOK].cfg_get = False                                                                                          # FortiOS 7.4+ POST backup fallback
    r = P(f"/netpatch/plans/{H1}/fortigate/execute", {"confirm": "UPGRADE"}); assert "finished" in msg(r), msg(r)
    assert DEVS[HAOK].ver == "7.2.10" and E(H1)["status"] == "completed"
    # unlicensed FortiGate: empty FortiGuard list (and a 403 on the firmware query) -> clear warning pointing to upload, never a crash
    U2 = plan(UPL, "7.2.10"); approve(U2)
    r = P(f"/netpatch/plans/{U2}/fortigate/preflight", {"source": "fortiguard"}); assert r.status_code == 303 and "FAILED" in msg(r) and "Upload a firmware file" in msg(r), msg(r)
    up = json.loads(E(U2)["preflight_json"]); assert up["firmware"]["fortiguard"] == "empty" and E(U2)["status"] == "preflight_failed"
    fwc = next(x for x in up["checks"] if x["name"] == "Firmware inventory (FortiGuard)"); assert not fwc["blocking"] and "unlicensed" in fwc["detail"] and "source: upload" in fwc["detail"]
    DEVS[UPL].fw_forbidden = True
    r = P(f"/netpatch/plans/{U2}/fortigate/preflight", {"source": "fortiguard"}); assert "FAILED" in msg(r) and "Upload a firmware file" in msg(r), msg(r)
    up = json.loads(E(U2)["preflight_json"]); assert up["firmware"]["fortiguard"] == "unavailable" and "HTTP 403" in up["firmware"]["error"] and not up.get("error")
    assert "Upload a firmware file" in c.get(f"/netpatch/plans/{U2}/fortigate").text
    r = P(f"/netpatch/plans/{U2}/fortigate/preflight", {"source": "upload"}); assert "passed" in msg(r), msg(r)   # upload path still passes (warning shown, not blocking)
    assert E(U2)["status"] == "preflight_ok" and json.loads(E(U2)["preflight_json"])["firmware"]["fortiguard"] == "unavailable"
    assert not DEVS[UPL].upgrades
    r = P(f"/netpatch/plans/{U2}/fortigate/execute", {"confirm": "UPGRADE"}); assert "firmware image" in msg(r), msg(r)
    r = P(f"/netpatch/plans/{U2}/fortigate/execute", {"confirm": "UPGRADE"}, files={"firmware": ("FGT_61E-v7-build1706-FORTINET.out", b"FAKEFW 7.2.10 " + b"x" * 64)})
    assert "finished" in msg(r), msg(r)
    assert DEVS[UPL].ver == "7.2.10" and DEVS[UPL].upgrades[0]["source"] == "upload" and DEVS[UPL].upgrades[0]["filename"].endswith(".out") and osv(UPL).endswith("7.2.10 build1639")
    assert "file_content" not in E(U2)["steps_json"] and "FAKEFW" not in json.dumps(q("SELECT * FROM fortigate_patch_exec"))
    ok("gated upgrade: approval, checklist, typed UPGRADE; backup SHA-256 + timestamp evidence, FortiGuard image load, recovery poll, version verify, CMDB os_version; multi-hop path; HA re-check aborts before change; POST backup fallback; unlicensed FortiGate (empty FortiGuard list / 403) -> actionable upload warning, upload source executes")

    # ------------------------------------------------ 3. gated downgrade
    D1 = plan(SOLO, "7.2.8"); approve(D1)
    P(f"/netpatch/plans/{D1}/fortigate/preflight", {}); assert E(D1)["direction"] == "downgrade" and E(D1)["status"] == "preflight_ok"
    page = c.get(f"/netpatch/plans/{D1}/fortigate").text; assert "Type <b>DOWNGRADE</b>" in page and "lose configuration syntax" in page
    n0 = len(DEVS[SOLO].upgrades)
    r = P(f"/netpatch/plans/{D1}/fortigate/execute", {"confirm": "UPGRADE"}); assert "Type DOWNGRADE" in msg(r) and len(DEVS[SOLO].upgrades) == n0
    r = P(f"/netpatch/plans/{D1}/fortigate/execute", {"confirm": "DOWNGRADE"}); assert "finished" in msg(r), msg(r)
    assert DEVS[SOLO].ver == "7.2.8" and osv(SOLO) == "FortiOS v7.2.8 build1639" and E(D1)["status"] == "completed" and json.loads(E(D1)["evidence_json"])["backup"]["sha256"]
    ok("gated downgrade: typed DOWNGRADE required (UPGRADE rejected), backup first, image loaded, verified, CMDB os_version updated")
    FU.POLLS = 2; D2 = plan(SOLO, "7.2.9"); approve(D2); P(f"/netpatch/plans/{D2}/fortigate/preflight", {}); assert E(D2)["status"] == "preflight_ok"
    r = P(f"/netpatch/plans/{D2}/fortigate/execute", {"confirm": "UPGRADE"})            # device stays down longer than the poll limit
    assert E(D2)["status"] == "failed" and "did not come back" in E(D2)["error"] and osv(SOLO) == "FortiOS v7.2.8 build1639", E(D2)["error"]
    assert json.loads(E(D2)["steps_json"])[-2]["kind"] == "verify_online" and json.loads(E(D2)["steps_json"])[-2]["status"] == "failed"
    DEVS[SOLO].down = 0; FU.POLLS = 8
    ok("recovery timeout: plan execution marked failed cleanly at verify_online, CMDB os_version untouched")

    # ------------------------------------------------ 4. security
    X = plan(BDEV, "7.4.5")                                  # Org B plan
    r = c.post(f"/netpatch/plans/{X}/fortigate/preflight", data={}, follow_redirects=False); assert r.status_code in (400, 403), r.status_code
    r = c.post(f"/netpatch/plans/{X}/fortigate/execute", data={"confirm": "UPGRADE"}, follow_redirects=False); assert r.status_code in (400, 403)
    assert not E(X)
    W = plan(PA, "11.1.6")                                   # wrong vendor
    n0 = sum(len(d.calls) for d in DEVS.values())
    r = P(f"/netpatch/plans/{W}/fortigate/preflight", {}); assert "only available for FortiGate" in msg(r) and not E(W)
    r = P(f"/netpatch/plans/{W}/fortigate/execute", {"confirm": "UPGRADE"}); assert "only available for FortiGate" in msg(r)
    assert c.get(f"/netpatch/plans/{W}/fortigate").status_code == 404 and sum(len(d.calls) for d in DEVS.values()) == n0
    Y = plan(HAOK, "7.4.5")                                  # Org A plan
    for un in ("aud", "netro", "netb"):
        login(un)
        assert P(f"/netpatch/plans/{Y}/fortigate/preflight", {}).status_code in (403, 404), un
        assert P(f"/netpatch/plans/{Y}/fortigate/execute", {"confirm": "UPGRADE"}).status_code in (403, 404), un
    assert not E(Y)
    login("netb")                                            # Org B engineer vs Org A plan: hidden
    assert c.get(f"/netpatch/plans/{Y}/fortigate").status_code in (403, 404) and c.get(f"/netpatch/plans/{Y}/fortigate/exec.json").status_code in (403, 404)
    assert P(f"/netpatch/plans/{X}/fortigate/preflight", {}).status_code == 303 and E(X)["status"] == "preflight_ok"   # own org OK
    login("neteng")
    assert P(f"/netpatch/plans/{X}/fortigate/preflight", {}).status_code in (403, 404) and P(f"/netpatch/plans/{X}/fortigate/execute", {"confirm": "UPGRADE"}).status_code in (403, 404)
    assert P(f"/netpatch/plans/{Y}/fortigate/preflight", {}).status_code == 303 and E(Y)["status"] == "preflight_ok"
    ok("CSRF 400/403; Auditor, read-only tenant role and other-org engineer blocked; cross-org pre-flight / execute / page hidden; wrong-vendor plan rejected without device calls")

    # token secrecy
    login("padm")
    allcalls = [x for d in DEVS.values() for x in d.calls]
    assert allcalls and all(a_ == f"Bearer {TOKEN}" for _m, _p, _q, a_ in allcalls) and not any("access_token" in qq or TOKEN in qq for _m, _p, qq, _a in allcalls)
    assert not any(d.violations for d in DEVS.values())
    blobs = [json.dumps(q(f"SELECT * FROM {t}")) for t in ("fortigate_patch_exec", "network_patch_audit", "audit", "network_patch_plans")]
    for pid in (S1, M1, D1, Y, U2):
        blobs += [c.get(f"/netpatch/plans/{pid}/fortigate").text, c.get(f"/netpatch/plans/{pid}").text, c.get(f"/netpatch/plans/{pid}/fortigate/exec.json").text,
                  c.get(f"/netpatch/plans/{pid}/runbook.txt").text]
    blobs += LOGS
    assert not any(TOKEN in b or TOKEN[:20] in b for b in blobs), "token leaked"
    assert not any(CFG_SECRET in b for b in blobs), "raw config leaked"
    assert TOKEN not in FU._scrub(f"http://h/x?access_token={TOKEN}&a=1 Bearer {TOKEN}", TOKEN) and "***" in FU._scrub(f"Authorization: Bearer {TOKEN}")
    try: FU.Fgt({"host": "127.0.0.1", "port": 1, "token": TOKEN}).req("GET", "/x", {"access_token": TOKEN}); assert False
    except FU.FgtError as e_: assert e_.code == "insecure" and TOKEN not in e_.msg
    ok("Bearer token only in the Authorization header: never in query strings, DB rows, audit, logs, HTML, JSON or runbooks; raw config never stored")

    # ------------------------------------------------ 5. UI
    page = c.get(f"/netpatch/plans/{Y}/fortigate"); assert page.status_code == 200
    t = page.text
    assert re.search(r'name="csrf-token" content="[^"]+"', t) and 'name="csrf_token" value="' in t and "Run pre-flight (read-only)" in t and "allow a self-signed certificate" in t
    assert "FortiGate upgrade / pre-flight" in t and "HA peer / sync status" in t and TOKEN not in t
    assert f'/netpatch/plans/{Y}/fortigate' in c.get(f"/netpatch/plans/{Y}").text and f'/netpatch/plans/{Y}/fortigate' in c.get("/netpatch?tab=plans").text
    assert "/fortigate" not in c.get(f"/netpatch/plans/{W}").text
    ov = c.get("/netpatch").text
    labs = re.findall(r"<tr><td>([^<]+)</td><td><span class=\"pill\">(?:Live|Runbook|Simulated)", ov); assert labs == sorted(labs, key=str.lower) and len(labs) == 15
    assert re.search(r"<tr><td>FortiGate</td><td><span class=\"pill\">Live REST API pre-flight \+ gated upgrade / downgrade", ov)
    assert "FortiGate upgrade page" in N.runbook({"vendor": "fortigate", "status": "planned"}, {"name": "g"})
    ok("UI: /netpatch/plans/{id}/fortigate renders with CSRF, links from the plan page and Upgrade plans tab, alphabetical vendor execution table shows FortiGate live REST API")
for s in SERVERS: s.shutdown()
print("ALL PASS")
