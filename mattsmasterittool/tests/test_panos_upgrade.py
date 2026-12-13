"""PAN-OS / Panorama upgrade + downgrade execution in Network patching (app/p4/panos_upgrade.py) against a FAKE PAN-OS XML API
(no network calls): hop planner, solo firewall dry-run + execution, Panorama-managed firewall (direct_blocked, Panorama first, batch
deployment through Panorama with target=<serial> reads), Panorama downgrade guardrail, every execute gate, CSRF, RBAC, tenancy and
API-key secrecy (never in logs, audit, DB rows, pages or JSON)."""
import os, sys, tempfile, re, json
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, q, now
from app import scanner
from app.p4 import netpatch as N
from app.p4 import panos_upgrade as PU
def ok(m): print("PASS", m)

# ---------------------------------------------------------------- hop planner (pure)
V = PU.PanVer.parse
assert V("11.1.6-h32") > V("11.1.6-h7") > V("11.1.6") and V("11.1.10") > V("11.1.6") and V("11.2.0") > V("11.1.13-h17")
assert str(V("12.1.10-h4")) == "12.1.10-h4" and PU.PanVer.maybe("junk") is None
acts = lambda h: [(s["action"], s["version"]) for s in h["steps"]]
h = PU.plan_hops("11.2.4", "11.2.16-h3")
assert h["direction"] == "upgrade" and acts(h) == [("download", "11.2.16-h3"), ("install", "11.2.16-h3"), ("reboot", "11.2.16-h3")] and not h["errors"]
h = PU.plan_hops("11.2.16-h3", "11.2.4")
assert h["direction"] == "downgrade" and acts(h) == [("download", "11.2.4"), ("install", "11.2.4"), ("reboot", "11.2.4")]
assert any("Downgrade" in w for w in h["warnings"])
h = PU.plan_hops("11.1.13-h17", "11.2.16-h3")
assert acts(h) == [("download", "11.2.0"), ("download", "11.2.16-h3"), ("install", "11.2.16-h3"), ("reboot", "11.2.16-h3")]
assert [s["kind"] for s in h["steps"]] == ["download_base", "download_target", "install", "reboot"] and not h["warnings"]
h = PU.plan_hops("11.1.13-h17", "11.2.0"); assert acts(h) == [("download", "11.2.0"), ("install", "11.2.0"), ("reboot", "11.2.0")]
h = PU.plan_hops("10.2.9-h1", "11.2.16-h3")
assert [v for a, v in acts(h) if a == "install"] == ["11.0.0", "11.1.0", "11.2.16-h3"] and any("Multi-release" in w for w in h["warnings"])
av = [{"version": v, "downloaded": v in ("10.2.9-h1", "11.1.0")} for v in ("10.2.9-h1", "11.1.0", "11.1.6-h7", "11.2.0", "11.2.16-h3")]
h = PU.plan_hops("10.2.9-h1", "11.2.16-h3", available=av)   # device offers no 11.0: intermediate trains come from the device list
assert [v for a, v in acts(h) if a == "install"] == ["11.1.6-h7", "11.2.16-h3"] and h["steps"][0]["skip"] and not h["errors"]
assert PU.plan_hops("10.2.9-h1", "11.2.9", available=av)["errors"]                                    # target not offered
assert PU.plan_hops("11.2.4", "11.2.4")["errors"] and PU.plan_hops("x", "11.2.4")["errors"]
h = PU.plan_hops("11.2.4", "10.2.9-h1")
assert h["direction"] == "downgrade" and [v for a, v in acts(h) if a == "install"] == ["11.1.0", "11.0.0", "10.2.9-h1"] and any("across feature releases" in w for w in h["warnings"])
adv = " ".join(PU.plan_hops("11.2.16-h3", "12.1.10-h4", "panorama")["advisories"])
assert "224 GB" in adv and "Panorama first" in adv and "Dynamic Updates" in adv and "12.1.0" in adv
assert "224 GB" not in " ".join(PU.plan_hops("11.2.4", "11.2.16-h3", "panorama")["advisories"])
assert "passive" in " ".join(PU.plan_hops("11.2.4", "11.2.16-h3")["advisories"])
ok("hop planner: same-release up/down, cross-release base .0, multi-release hops (static + device list), downgrade across releases, advisories (Panorama 12.1 224 GB)")

# ---------------------------------------------------------------- fake PAN-OS XML API
KEY = "LUFRPT1-TEST-KEY-" + "Zm9vYmFyYmF6cXV4" * 2
CALLS = []
def xml(inner): return f'<response status="success"><result>{inner}</result></response>'
ERR = '<response status="error"><msg><line>failed</line></msg></response>'
class Dev:
    def __init__(s, host, kind, ver, serial, hostname, avail, family="vm"):
        s.host, s.kind, s.ver, s.serial, s.hostname, s.family = host, kind, ver, serial, hostname, family
        s.avail = list(avail); s.dl = {ver}; s.pending = None; s.down = 0; s.managed = []; s.fail_install = False; s.ha = False
DEV = {}; JOBS = {}
def job(dev, ok_=True, effect=None):
    jid = str(len(JOBS) + 1); JOBS[jid] = {"polls": 0, "ok": ok_, "effect": effect, "dev": dev}; return xml(f"<job>{jid}</job>")
def install(d, v):
    tv = PU.PanVer.parse(v)
    need_base = tv.tkey != PU.PanVer.parse(d.ver).tkey and tv.base not in d.dl
    if v not in d.dl or need_base or d.fail_install: return job(d, False)
    return job(d, True, lambda: setattr(d, "pending", v))
def handle(d, cmd, via=None):
    if cmd == PU.C_INFO:
        if d.down: d.down -= 1; raise ConnectionError("connection refused")
        return xml(f"<system><hostname>{d.hostname}</hostname><serial>{d.serial}</serial><sw-version>{d.ver}</sw-version><model>{'Panorama' if d.kind == 'panorama' else 'PA-VM'}</model>"
                   f"<family>{d.family}</family><app-version>8999-9999</app-version><threat-version>8999-9999</threat-version></system>")
    if cmd == PU.C_HA: return xml(f"<enabled>{'yes' if d.ha else 'no'}</enabled>" + ("<group><local-info><state>passive</state></local-info><peer-info><state>active</state></peer-info></group>" if d.ha else ""))
    if cmd == PU.C_DISK: return xml("<![CDATA[Filesystem Size Used Avail Use% Mounted on\n/dev/sda5 16G 5G 11G 31% /opt/panrepo]]>")
    if cmd == PU.C_SWCHECK: return xml("<sw-updates><versions/></sw-updates>")
    if cmd == PU.C_SWINFO:
        return xml("<sw-updates><versions>" + "".join(f"<entry><version>{v}</version><downloaded>{'yes' if v in d.dl else 'no'}</downloaded><current>{'yes' if v == d.ver else 'no'}</current></entry>" for v in d.avail) + "</versions></sw-updates>")
    if cmd == PU.C_DEVICES:
        return xml("<devices>" + "".join(f"<entry name='{m.serial}'><serial>{m.serial}</serial><hostname>{m.hostname}</hostname><ip-address>{m.host}</ip-address><sw-version>{m.ver}</sw-version>"
                                         f"<family>{m.family}</family><connected>{'no' if m.down else 'yes'}</connected></entry>" for m in d.managed) + "</devices>")
    m = re.match(r"<show><jobs><id>(\d+)</id></jobs></show>", cmd)
    if m:
        j = JOBS[m[1]]; j["polls"] += 1
        if j["polls"] < 2: return xml("<job><status>ACT</status><result>PEND</result><progress>40</progress></job>")
        if j["ok"] and j["effect"]: j["effect"](); j["effect"] = None
        return xml(f"<job><status>FIN</status><result>{'OK' if j['ok'] else 'FAIL'}</result><progress>100</progress><details><line>{'done' if j['ok'] else 'install failed'}</line></details></job>")
    m = re.match(r"<request><system><software><download><version>([^<]+)</version>", cmd)
    if m: return job(d, m[1] in d.avail, lambda v=m[1]: d.dl.add(v))
    m = re.match(r"<request><system><software><install><version>([^<]+)</version>", cmd)
    if m: return install(d, m[1])
    if cmd == PU.C_RESTART:
        if d.pending: d.ver, d.pending = d.pending, None
        d.down = 2; return xml("<msg>restarting</msg>")
    if d.kind == "panorama":
        if cmd == "<request><batch><software><info></info></software></batch></request>":
            vs = sorted({v for x in d.managed for v in x.avail})
            return xml("<sw-updates><versions>" + "".join(f"<entry><version>{v}</version><filename>PanOS_vm-{v}</filename><downloaded>no</downloaded></entry>" for v in vs) + "</versions></sw-updates>")
        m = re.match(r"<request><batch><software><download><file>PanOS_vm-([^<]+)</file>", cmd)
        if m: return job(d, True, lambda v=m[1]: [x.dl.add(v) for x in d.managed])
        m = re.match(r"<request><batch><software><upload-install><devices>([^<]+)</devices><file>PanOS_vm-([^<]+)</file>", cmd)
        if m: return install(next(x for x in d.managed if x.serial == m[1]), m[2])
        m = re.match(r"<request><batch><reboot><devices>([^<]+)</devices>", cmd)
        if m: return handle(next(x for x in d.managed if x.serial == m[1]), PU.C_RESTART)
    return ERR
def transport(conn, params):
    assert conn["key"] == KEY and "key" not in params, "API key must travel only in the X-PAN-KEY header"
    d = DEV[conn["host"]]; tgt = params.get("target")
    CALLS.append((conn["host"], params["cmd"], tgt))
    if tgt:
        assert d.kind == "panorama"; return handle(next(x for x in d.managed if x.serial == tgt), params["cmd"], via=d)
    return handle(d, params["cmd"])
PU.TRANSPORT = transport; PU.RUN_SYNC = True; PU.POLL_S = PU.WAIT_S = 0; PU.JOB_POLLS = PU.WAIT_POLLS = 6

with TestClient(app, raise_server_exceptions=True) as c:
    org = {}
    for n in ("Org A", "Org B"):
        ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", (n, None, now())); org[n] = q("SELECT id FROM orgs WHERE name=?", (n,), one=True)["id"]
    A, B = org["Org A"], org["Org B"]
    for un, grp, pa in (("padm", "Admin,Network", 1), ("neteng", "Network", 0), ("aud", "Auditor", 0), ("isso", "ISSO", 0), ("pm", "PM", 0), ("srv", "Server", 0)):
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", (un, hashpw("Pw-12345678!x"), un, un + "@x.invalid", grp, pa))
        if not pa: ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", (un, A, "operator"))
    def mk(name, model, ver, host, serial, org_id, typ="Firewall"):
        aid = ex("INSERT INTO assets(name,type,vendor,model,os_version,serial,ip,org_id) VALUES(?,?,?,?,?,?,?,?)", (name, typ, "Palo Alto Networks", model, "PAN-OS " + ver, serial, host, org_id))
        ex("INSERT INTO device_creds(asset_id,method,vendor,host,port,creds_enc,verify_tls,enabled) VALUES(?,?,?,?,?,?,?,?)", (aid, "api", "paloalto", host, 443, scanner._enc({"api_key": KEY}), 0, 1))
        return aid
    # Org B: a standalone firewall (no Panorama in its org). Org A: Panorama + one managed firewall.
    SOLO = mk("fw-solo", "PA-440", "11.1.13-h17", "192.0.2.10", "000000000010", B)
    PANO = mk("pano1", "Panorama", "11.1.4", "192.0.2.20", "000000000020", A, "Management")
    FW = mk("fw-edge", "PA-VM", "10.2.9-h1", "192.0.2.30", "000000000030", A)
    DEV["192.0.2.10"] = Dev("192.0.2.10", "firewall", "11.1.13-h17", "000000000010", "fw-solo", ["11.1.13-h17", "11.2.0", "11.2.4", "11.2.16-h3"], family="400")
    DEV["192.0.2.20"] = Dev("192.0.2.20", "panorama", "11.1.4", "000000000020", "pano1", ["11.1.0", "11.1.4", "11.2.0", "11.2.4"])
    DEV["192.0.2.30"] = Dev("192.0.2.30", "firewall", "10.2.9-h1", "000000000030", "fw-edge", ["10.2.9-h1", "11.0.0", "11.1.0", "11.1.4", "11.2.0", "11.2.4"])
    DEV["192.0.2.20"].managed = [DEV["192.0.2.30"]]
    assert PU.mode_for(q("SELECT * FROM assets WHERE id=?", (SOLO,), one=True))[0] == "solo"
    assert PU.mode_for(q("SELECT * FROM assets WHERE id=?", (FW,), one=True))[0] == "managed" and PU.mode_for(q("SELECT * FROM assets WHERE id=?", (PANO,), one=True))[0] == "panorama"

    def login(un):
        c.cookies.clear(); t = c.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', t)
        c.post("/login", data={"username": un, "password": "Pw-12345678!x", **({"csrf_token": m.group(1)} if m else {})})
    tok = lambda: (re.search(r'name="csrf-token" content="([^"]+)"', c.get("/netpatch").text) or [None, ""])[1]
    P = lambda path, data: c.post(path, data={**data, "csrf_token": tok()}, follow_redirects=False)
    msg = lambda r: __import__("urllib.parse").parse.unquote(r.headers.get("location", ""))
    E = lambda pid: q("SELECT * FROM network_patch_exec WHERE plan_id=?", (pid,), one=True) or {}
    def plan(aid, target):
        r = P("/netpatch/plans/new", {"asset_id": str(aid), "target_version": target}); assert r.status_code == 303, r.status_code
        return q("SELECT id FROM network_patch_plans WHERE asset_id=? ORDER BY id DESC", (aid,), one=True)["id"]
    def tick(pid):
        pre, _ = N.checklist(q("SELECT vendor FROM network_patch_plans WHERE id=?", (pid,), one=True)["vendor"])
        P(f"/netpatch/plans/{pid}/checks", {"pre_" + k: "1" for k, _t in pre})
    status = lambda pid: q("SELECT status FROM network_patch_plans WHERE id=?", (pid,), one=True)["status"]
    osv = lambda aid: q("SELECT os_version FROM assets WHERE id=?", (aid,), one=True)["os_version"]

    login("padm")
    # ------------------------------------------------ solo firewall
    S1 = plan(SOLO, "11.2.16-h3"); assert status(S1) == "planned"
    r = P(f"/netpatch/plans/{S1}/execute", {"confirm": "UPGRADE"}); assert "must be approved" in msg(r)            # unapproved
    n0 = len(CALLS); r = P(f"/netpatch/plans/{S1}/preflight", {"route": "auto"}); assert "passed" in msg(r), msg(r)
    e = E(S1); pf = json.loads(e["preflight_json"]); hops = json.loads(e["hops_json"])
    assert e["status"] == "preflight_ok" and e["mode"] == "solo" and e["direction"] == "upgrade" and pf["ok"]
    assert [s["kind"] for s in hops["steps"]] == ["download_base", "download_target", "install", "reboot"] and hops["steps"][0]["version"] == "11.2.0"
    ro = [cmd for _h, cmd, _t in CALLS[n0:]]
    assert ro and not any(re.search(r"download|install|restart|reboot", x) for x in ro) and DEV["192.0.2.10"].ver == "11.1.13-h17"   # dry run is read-only
    assert {PU.C_INFO, PU.C_HA, PU.C_SWINFO, PU.C_DISK} <= set(ro)
    P(f"/netpatch/plans/{S1}/transition", {"action": "approve"}); assert status(S1) == "approved"
    r = P(f"/netpatch/plans/{S1}/execute", {"confirm": "UPGRADE"}); assert "checklist" in msg(r), msg(r)               # unticked pre-flight
    tick(S1)
    for bad in ("", "upgrade", "DOWNGRADE", "yes"):
        r = P(f"/netpatch/plans/{S1}/execute", {"confirm": bad}); assert "Type UPGRADE" in msg(r), (bad, msg(r))         # typed confirmation
    assert DEV["192.0.2.10"].ver == "11.1.13-h17" and not E(S1)["steps_json"].count("running")
    DEV["192.0.2.10"].fail_install = True
    r = P(f"/netpatch/plans/{S1}/execute", {"confirm": "UPGRADE"})
    assert E(S1)["status"] == "failed" and "install failed" in E(S1)["error"] and osv(SOLO) == "PAN-OS 11.1.13-h17" and status(S1) == "in_progress"
    r = P(f"/netpatch/plans/{S1}/execute", {"confirm": "UPGRADE"}); assert "pre-flight" in msg(r)                     # failed run needs a fresh dry run
    DEV["192.0.2.10"].fail_install = False
    P(f"/netpatch/plans/{S1}/preflight", {"route": "auto"}); assert E(S1)["status"] == "preflight_ok"
    assert json.loads(E(S1)["hops_json"])["steps"][0]["skip"]                                                          # 11.2.0 already downloaded by the failed run
    r = P(f"/netpatch/plans/{S1}/execute", {"confirm": "UPGRADE"}); assert "finished" in msg(r), msg(r)
    e = E(S1); steps = json.loads(e["steps_json"])
    assert e["status"] == "completed" and DEV["192.0.2.10"].ver == "11.2.16-h3" and osv(SOLO) == "PAN-OS 11.2.16-h3"
    assert [s["kind"] for s in steps if s["status"] == "ok"] == ["preflight", "install", "reboot", "verify_online", "completed"] and [s["kind"] for s in steps if s["status"] == "skipped"] == ["download_base", "download_target"]
    assert q("SELECT current_version FROM network_patch_plans WHERE id=?", (S1,), one=True)["current_version"] == "11.2.16-h3"
    log = " | ".join(x["action"] for x in q("SELECT action FROM network_patch_audit WHERE plan_id=?", (S1,)))
    assert "pre-flight" in log and "step install 11.2.16-h3" in log and "completed and verified" in log and "refused (confirm)" in log and "FAILED" in log
    assert q("SELECT 1 FROM audit WHERE action LIKE ?", (f"%plan #{S1} PAN-OS upgrade completed%",), one=True)
    page = c.get(f"/netpatch/plans/{S1}").text
    assert "Palo Alto PAN-OS execution" in page and "Standalone firewall" in page and "verify_online" in page
    j = c.get(f"/netpatch/plans/{S1}/exec.json").json(); assert j["status"] == "completed" and j["mode"] == "solo"
    ok("solo firewall: read-only dry run, gates (unapproved, unticked, typed confirm), failed job handling, full download -> job poll -> install -> reboot -> recovery verify, CMDB + audit")

    # ------------------------------------------------ Panorama-managed firewall
    F1 = plan(FW, "11.1.4"); P(f"/netpatch/plans/{F1}/transition", {"action": "approve"}); tick(F1)
    n0 = len(CALLS)
    r = P(f"/netpatch/plans/{F1}/preflight", {"route": "direct"}); assert "direct_blocked" in msg(r), msg(r)
    r = P(f"/netpatch/plans/{F1}/execute", {"confirm": "UPGRADE", "route": "direct"}); assert "direct_blocked" in msg(r)
    assert not [x for x in CALLS[n0:] if x[0] == "192.0.2.30"], "managed firewall's own API must never be contacted"
    ex("UPDATE assets SET os_version='PAN-OS 11.2.4' WHERE id=?", (PANO,))   # CMDB says Panorama is ahead, the live Panorama is not
    F2 = plan(FW, "11.2.4"); P(f"/netpatch/plans/{F2}/transition", {"action": "approve"}); tick(F2)
    r = P(f"/netpatch/plans/{F2}/preflight", {}); assert "FAILED" in msg(r) and "Panorama first" in msg(r), msg(r)
    ex("UPDATE assets SET os_version='PAN-OS 11.1.4' WHERE id=?", (PANO,))
    r = P(f"/netpatch/plans/{F2}/execute", {"confirm": "UPGRADE"}); assert "above managing Panorama" in msg(r), msg(r)     # CMDB guardrail
    P(f"/netpatch/plans/{F2}/transition", {"action": "block", "notes": "superseded"})
    # Panorama first: upgrade Panorama 11.1.4 -> 11.2.4 on its own API (background worker thread this time)
    PZ = plan(PANO, "11.2.4"); P(f"/netpatch/plans/{PZ}/transition", {"action": "approve"}); tick(PZ)
    r = P(f"/netpatch/plans/{PZ}/preflight", {}); assert "passed" in msg(r), msg(r)
    PU.RUN_SYNC = False
    r = P(f"/netpatch/plans/{PZ}/execute", {"confirm": "UPGRADE"}); assert "started" in msg(r)
    PU._threads[PZ].join(30); PU.RUN_SYNC = True
    assert E(PZ)["status"] == "completed" and DEV["192.0.2.20"].ver == "11.2.4" and osv(PANO) == "PAN-OS 11.2.4"
    # firewall now goes 10.2.9-h1 -> 11.2.4 through Panorama (multi-release: 11.0, 11.1 stepping stones)
    F3 = plan(FW, "11.2.4"); assert status(F3) == "planned"; P(f"/netpatch/plans/{F3}/transition", {"action": "approve"}); tick(F3)
    r = P(f"/netpatch/plans/{F3}/preflight", {"route": "panorama"}); assert "passed" in msg(r), msg(r)
    hops = json.loads(E(F3)["hops_json"]); assert [s["version"] for s in hops["steps"] if s["action"] == "install"] == ["11.0.0", "11.1.4", "11.2.4"]
    n0 = len(CALLS)
    r = P(f"/netpatch/plans/{F3}/execute", {"confirm": "UPGRADE", "route": "panorama"}); assert "finished" in msg(r), msg(r)
    assert E(F3)["status"] == "completed" and DEV["192.0.2.30"].ver == "11.2.4" and osv(FW) == "PAN-OS 11.2.4"
    run = CALLS[n0:]
    assert all(h == "192.0.2.20" for h, _c, _t in run), "everything goes through Panorama"
    assert any("<batch><software><upload-install><devices>000000000030</devices>" in cmd for _h, cmd, _t in run)
    assert any("<batch><reboot><devices>000000000030" in cmd for _h, cmd, _t in run)
    assert any(t == "000000000030" and cmd == PU.C_INFO for _h, cmd, t in run)
    assert "via Panorama" in c.get(f"/netpatch/plans/{F3}").text
    ok("Panorama-managed firewall: direct_blocked (never touches the firewall API), live Panorama-first block, CMDB guardrail, Panorama upgraded first (background worker), multi-release via Panorama batch deployment + target=<serial>")

    # ------------------------------------------------ Panorama downgrade guardrail
    PD = plan(PANO, "11.1.4"); assert status(PD) == "blocked" and "below managed firewall" in q("SELECT blocked_reason FROM network_patch_plans WHERE id=?", (PD,), one=True)["blocked_reason"]
    r = P(f"/netpatch/plans/{PD}/execute", {"confirm": "DOWNGRADE"}); assert "must be approved" in msg(r)
    ex("UPDATE assets SET os_version='PAN-OS 11.1.4' WHERE id=?", (FW,))   # stale CMDB: live firewall still 11.2.4
    P(f"/netpatch/plans/{PD}/transition", {"action": "recheck"}); P(f"/netpatch/plans/{PD}/transition", {"action": "approve"}); tick(PD)
    r = P(f"/netpatch/plans/{PD}/preflight", {}); assert "FAILED" in msg(r) and "downgrade them first" in msg(r), msg(r)                 # live check
    ex("UPDATE assets SET os_version='PAN-OS 11.2.4' WHERE id=?", (FW,))
    r = P(f"/netpatch/plans/{PD}/execute", {"confirm": "DOWNGRADE"}); assert "below managed firewall" in msg(r), msg(r)
    # downgrade the firewall first (11.2.4 -> 11.1.4 through Panorama), then Panorama
    FD = plan(FW, "11.1.4"); P(f"/netpatch/plans/{FD}/transition", {"action": "approve"}); tick(FD)
    P(f"/netpatch/plans/{FD}/preflight", {}); assert E(FD)["direction"] == "downgrade"
    r = P(f"/netpatch/plans/{FD}/execute", {"confirm": "UPGRADE"}); assert "Type DOWNGRADE" in msg(r)
    r = P(f"/netpatch/plans/{FD}/execute", {"confirm": "DOWNGRADE"}); assert "finished" in msg(r), msg(r)
    assert DEV["192.0.2.30"].ver == "11.1.4" and osv(FW) == "PAN-OS 11.1.4"
    P(f"/netpatch/plans/{PD}/transition", {"action": "recheck"}); P(f"/netpatch/plans/{PD}/transition", {"action": "approve"})
    r = P(f"/netpatch/plans/{PD}/preflight", {}); assert "passed" in msg(r), msg(r)
    r = P(f"/netpatch/plans/{PD}/execute", {"confirm": "DOWNGRADE"}); assert "finished" in msg(r), msg(r)
    assert DEV["192.0.2.20"].ver == "11.1.4" and osv(PANO) == "PAN-OS 11.1.4"
    ok("Panorama downgrade: blocked below a managed firewall (CMDB + live), allowed after the firewall is downgraded first; DOWNGRADE confirmation")

    # ------------------------------------------------ runbook + vendor summary
    rb = c.get(f"/netpatch/plans/{F3}/runbook.txt").text
    for s in ("ONLY through Panorama", "direct_blocked", "show system info", "show high-availability state", "show routing route", "show vpn ipsec-sa",
              "show session info", "export device-state", "request high-availability state suspend"):
        assert s in rb, s
    rbp = N.runbook({"id": 1, "vendor": "panorama", "current_version": "11.2.16-h3", "target_version": "12.1.10-h4", "status": "planned"}, {"name": "p"})
    assert "224 GB" in rbp and "Log Collectors" in rbp and "Base image rule" in rbp and "download 12.1.0" in rbp
    ov = c.get("/netpatch").text
    assert "Vendor execution &amp; limitations" in ov and "Live XML API execution" in ov and "Simulated / runbook only" in ov
    labs = re.findall(r"<tr><td>([^<]+)</td><td><span class=\"pill\">(?:Live|Runbook|Simulated)", ov); assert labs == sorted(labs, key=str.lower) and len(labs) == 15
    ok("runbooks: computed hop plan, solo / Panorama-managed path, HA sequence, pre/post CLI, 224 GB advisory; alphabetical vendor execution & limitations table")

    # ------------------------------------------------ CSRF, RBAC, tenancy
    X = plan(SOLO, "11.2.4")   # downgrade plan in Org B
    r = c.post(f"/netpatch/plans/{X}/preflight", data={"route": "auto"}, follow_redirects=False); assert r.status_code in (400, 403), r.status_code
    r = c.post(f"/netpatch/plans/{X}/execute", data={"confirm": "DOWNGRADE"}, follow_redirects=False); assert r.status_code in (400, 403)
    Y = plan(PANO, "11.2.4")   # Org A plan
    for un in ("aud", "isso", "pm", "srv"):
        login(un)
        assert P(f"/netpatch/plans/{Y}/preflight", {}).status_code == 403, un
        assert P(f"/netpatch/plans/{Y}/execute", {"confirm": "UPGRADE"}).status_code == 403, un
    login("neteng")
    assert P(f"/netpatch/plans/{Y}/preflight", {}).status_code == 303 and E(Y)["status"] == "preflight_ok"      # in-org Network engineer may dry-run
    r = P(f"/netpatch/plans/{X}/preflight", {}); assert r.status_code in (403, 404), r.status_code               # other org: no existence leak
    assert P(f"/netpatch/plans/{X}/execute", {"confirm": "DOWNGRADE"}).status_code in (403, 404) and not E(X)
    assert c.get(f"/netpatch/plans/{X}/exec.json").status_code in (403, 404)
    ok("CSRF 400/403, Auditor / ISSO / PM / Server 403, Network engineer in-org OK, cross-org 404 (tenancy hides other orgs' plans)")

    # ------------------------------------------------ API key never leaks
    login("padm")
    blobs = [json.dumps(q("SELECT * FROM network_patch_exec")), json.dumps(q("SELECT * FROM network_patch_audit")), json.dumps(q("SELECT * FROM audit")),
             json.dumps(q("SELECT * FROM network_patch_plans"))]
    for pid in (S1, F3, PD, Y): blobs += [c.get(f"/netpatch/plans/{pid}").text, c.get(f"/netpatch/plans/{pid}/exec.json").text, c.get(f"/netpatch/plans/{pid}/runbook.txt").text]
    assert not any(KEY in b or KEY[:20] in b for b in blobs)
    assert PU._scrub(f"https://h/api/?type=op&key={KEY}&cmd=x", KEY).count("***") >= 1 and KEY not in PU._scrub(f"boom {KEY}", KEY)
    ok("API key never in DB rows, audit logs, plan pages, JSON or runbooks; error text is scrubbed")
print("ALL PASS")
