"""0.32.0 Admin Master CMDB Sync: RBAC + CSRF, every source toggle, manual-field preservation vs overwrite, agent refresh_inventory
queueing + job pickup reconcile, single-asset Sync Now, single-run lock, schedule OFF by default (interval/daily/weekly next run, never at
startup, missed windows skipped), run history, live status JSON and CSV export, nav entry alphabetical."""
import os, sys, tempfile, re, json, time, threading, datetime as dt
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, q
from app import nav, agents, agentless
def ok(m): print("PASS", m)

adm = {"username": "x", "is_platform_admin": True, "is_admin": True, "group_list": ["Admin"]}
sec = [s for s in nav.menu_for(adm, "/cmdb/sync")["sections"] if s["name"] == "Inventory"][0]
labels = [l for _h, l in sec["links"]]; assert "CMDB Sync" in labels and all([l for _h, l in b["links"]] == sorted([l for _h, l in b["links"]], key=str.lower) for b in sec["subs"])
srv = {"username": "s", "is_platform_admin": False, "is_admin": False, "group_list": ["Server"]}
assert "/cmdb/sync" not in {h for s in nav.menu_for(srv, "/")["sections"] for h, _l in s["links"]}
ok("nav: CMDB Sync under Assets & Network, alphabetical, admins only")

with TestClient(app, raise_server_exceptions=True) as c:
    from app.p4 import cmdbsync as S, patching
    assert list(S.SOURCES.values()) == sorted(S.SOURCES.values()), "source labels alphabetical"
    r = c.get("/cmdb/sync", follow_redirects=False); assert r.status_code in (302, 303) and "/login" in r.headers["location"]; ok("signed out /cmdb/sync -> /login")
    ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES('padm',?,'A','a@x.invalid','Admin',1)", (hashpw("Pw-12345678!x"),))
    ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES('srv1',?,'S','s@x.invalid','Server',0)", (hashpw("Pw-12345678!x"),))
    def login(cl, un):
        t = cl.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', t)
        cl.post("/login", data={"username": un, "password": "Pw-12345678!x", **({"csrf_token": m.group(1)} if m else {})})
    def tok(cl): return (re.search(r'name="csrf-token" content="([^"]+)"', cl.get("/about").text) or [None, ""])[1]
    with TestClient(app) as c2:
        login(c2, "srv1")
        assert c2.get("/cmdb/sync").status_code == 403
        assert c2.post("/cmdb/sync/run", data={"src": "agents", "csrf_token": tok(c2)}).status_code == 403
        assert c2.post("/cmdb/sync/schedule", data={"enabled": "1", "ssrc": "agents", "csrf_token": tok(c2)}).status_code == 403
        assert c2.get("/cmdb/sync/runs/1/status").status_code == 403
    ok("non-admin: page, run, schedule, status -> 403")
    login(c, "padm")
    assert c.get("/cmdb/sync").status_code == 200
    r = c.post("/cmdb/sync/run", data={"src": "agents"}, follow_redirects=False); assert r.status_code in (400, 403), r.status_code
    assert not q("SELECT id FROM cmdb_sync_runs"); ok("POST without CSRF token refused, no run created")

    # ---- schedule OFF by default; never at startup
    sc = S.sched(); assert sc["enabled"] is False and S.next_run(sc) is None and not S.due(sc)
    calls = []; orig = S.start_run; S.start_run = lambda *a, **k: calls.append(a) or 0
    S.tick(); assert calls == []; S.start_run = orig
    assert "Disabled" in c.get("/cmdb/sync").text and "Enable scheduled Master CMDB Sync" in c.get("/cmdb/sync").text
    ok("schedule OFF by default: Disabled, tick is a no-op")
    t0 = dt.datetime(2026, 12, 14, 10, 0)   # Monday
    base = {"enabled": True, "mode": "interval", "hours": 6, "time": "02:00", "day": "Daily", "sources": ["agents"], "last": "2026-12-14 07:00:00", "enabled_at": ""}
    assert S.next_run(base, t0) == dt.datetime(2026, 12, 14, 13, 0)
    assert S.next_run(dict(base, last="2026-12-13 01:00:00"), t0) == dt.datetime(2026, 12, 14, 13, 0), "missed interval slots skipped"
    d = dict(base, mode="time", time="02:30", day="Daily"); assert S.next_run(d, t0) == dt.datetime(2026, 12, 15, 2, 30)
    w = dict(d, day="Friday"); assert S.next_run(w, t0) == dt.datetime(2026, 12, 18, 2, 30)
    assert S.next_run(dict(d, time="11:00"), t0) == dt.datetime(2026, 12, 14, 11, 0)
    st = dt.datetime(2026, 12, 15, 2, 31)   # process started one minute after the 02:30 window: no catch-up at startup
    assert not S.due(d, dt.datetime(2026, 12, 15, 2, 32), started=st)
    assert S.due(d, dt.datetime(2026, 12, 15, 2, 32), started=dt.datetime(2026, 12, 14, 0, 0))
    assert not S.due(d, dt.datetime(2026, 12, 15, 2, 50), started=dt.datetime(2026, 12, 14, 0, 0)), "late window skipped"
    assert not S.due(dict(d, last="2026-12-15 02:30:10"), dt.datetime(2026, 12, 15, 2, 32), started=dt.datetime(2026, 12, 14)), "no double fire"
    assert not S.due(dict(d, enabled=False), dt.datetime(2026, 12, 15, 2, 32), started=dt.datetime(2026, 12, 14))
    assert not S.due(dict(base, last="", enabled_at=""), dt.datetime.now()), "interval never fires immediately"
    ok("schedule math: every N h, daily, weekly; never at startup; missed/late windows skipped; no double fire")
    r = c.post("/cmdb/sync/schedule", data={"enabled": "1", "mode": "time", "time": "03:15", "day": "Sunday", "ssrc": ["api", "agents"], "csrf_token": tok(c)})
    sc = S.sched(); assert sc["enabled"] and sc["day"] == "Sunday" and sc["time"] == "03:15" and sc["sources"] == ["agents", "api"] or set(sc["sources"]) == {"agents", "api"}
    assert S.next_run(sc).weekday() == 6
    c.post("/cmdb/sync/schedule", data={"mode": "interval", "hours": "12", "ssrc": "agents", "csrf_token": tok(c)}); assert not S.sched()["enabled"]
    au = [x["action"] for x in q("SELECT action FROM audit WHERE action LIKE 'cmdb sync: schedule%'")]; assert len(au) == 2 and "ON" in au[0] and "OFF" in au[1]
    ok("schedule save ON/OFF audited; weekly next run lands on the chosen weekday")

    # ---- fixtures: agent server, API firewall, SNMP switch, SSH router, manual asset
    _e, lt = agents.new_enrollment("l", "ubuntu", "padm")
    rl, _ = agents.enroll(lt, {"hostname": "ut-lin", "ip": "198.51.100.10", "platform": "ubuntu", "os": "Ubuntu 22.04.4 LTS"}, "198.51.100.10"); LA = rl["asset_id"]
    H = {"X-Agent-Token": rl["agent_key"]}
    inv = {"os": {"family": "linux", "name": "Ubuntu 22.04.4 LTS", "version": "22.04", "kernel": "5.15.0-1", "arch": "x86_64"}, "packages": [{"name": "vim", "version": "1"}], "pending": []}
    c.post("/api/agent/ingest", json={"platform": "ubuntu", "version": "2.2.0", "os": "Ubuntu 22.04.4 LTS", "inventory": inv}, headers=H)
    assert q("SELECT os_version FROM assets WHERE id=?", (LA,), one=True)["os_version"].startswith("Ubuntu 22.04.4 LTS")
    # tonight's OS upgrade: agent reports the new OS on its normal check-in -> CMDB follows (auto value, not hand-typed)
    c.post("/api/agent/ingest", json={"platform": "ubuntu", "version": "2.2.0", "os": "Ubuntu 24.04.5 LTS"}, headers=H)
    assert q("SELECT os_version FROM assets WHERE id=?", (LA,), one=True)["os_version"] == "Ubuntu 24.04.5 LTS"
    c.post("/api/agent/ingest", json={"platform": "ubuntu", "version": "2.2.0", "os": "Ubuntu 24.04.5 LTS", "inventory": dict(inv, os=dict(inv["os"], name="Ubuntu 24.04.5 LTS", kernel="6.8.0-1"))}, headers=H)
    full = q("SELECT os_version FROM assets WHERE id=?", (LA,), one=True)["os_version"]; assert full == "Ubuntu 24.04.5 LTS · kernel 6.8.0-1", full
    c.post("/api/agent/ingest", json={"platform": "ubuntu", "version": "2.2.0", "os": "Ubuntu 24.04.5 LTS"}, headers=H)
    assert q("SELECT os_version FROM assets WHERE id=?", (LA,), one=True)["os_version"] == full, "no flapping between check-in and inventory strings"
    ok("agent-reported OS upgrade replaces the auto-populated CMDB OS (even the kernel-suffixed inventory string)")
    FW = ex("INSERT INTO assets(name,type,ip,os_version,model,serial,agent_token) VALUES('ut-fw','Firewall','198.51.100.20','PAN-OS 11.1.0','PA-440','OLD1','t1')")
    SW = ex("INSERT INTO assets(name,type,ip,site,agent_token) VALUES('ut-sw','Switch','198.51.100.30','Lab-B','t2')")
    RT = ex("INSERT INTO assets(name,type,ip,os_version,agent_token) VALUES('ut-rt','Router','198.51.100.40','Typed by hand 1.0','t3')")
    S.record_auto(FW, "os_version", "PAN-OS 11.1.0", "api")
    fake = {"vendor": "paloalto", "host": "", "port": 443, "verify": False, "cr": {"api_key": "x"}}
    S._conn = lambda a, m: ((dict(fake, host=a["ip"], vendor="paloalto" if m == "api" else "vyos"), None) if (a["id"] == FW and m == "api") or (a["id"] == RT and m == "ssh") else (None, f"no saved read-only {m.upper()} connection"))
    seen = []
    agentless.poll_api = lambda v, h, p, cr, verify=False: seen.append(("api", h)) or {"version": "PAN-OS 11.2.4", "model": "PA-440", "serial": "NEW9", "hostname": "ut-fw"}
    agentless.poll_ssh = lambda v, h, p, cr: seen.append(("ssh", h)) or {"version": "VyOS 1.5", "model": "VyOS", "serial": None, "hostname": "ut-rt"}
    import app.snmpv3 as V, app.monitor as MON
    V.asset_cfg = lambda a: {"user": "u"} if a and a.get("id") == SW else None
    async def ident(ip, cfg, timeout=2): seen.append(("snmp", ip)); return {"sysDescr": "Cisco IOS XE 17.9\nmore", "sysName": "ut-sw", "sysLocation": "Rack 4", "serial": "SNMP1", "model": "C9300"}
    async def poll(ip, au, timeout=2): return {"iface_up": 20, "iface_down": 4}
    agents.snmp_identify = ident; MON.snmp_poll = poll; agents.snmp_auth_obj = lambda cfg: None
    from app.p4 import certmon, topo
    certmon.asset_targets = lambda a, explicit=False: [443] if a["id"] == FW else []
    certmon.probe_asset = lambda a, explicit=True: (ex("INSERT INTO certs(name,asset_id,not_after) VALUES('ut-cert',?,'2027-01-01')", (a["id"],)) and 1, [])
    certmon.device_assets = lambda: []
    topo.collect_all = lambda only=None, enabled=None: {"links": 3}
    topo.API_COLLECTORS = {"paloalto": lambda cn: ({"ifaces": [{"name": "ethernet1/1"}, {"name": "ethernet1/2"}]}, [])}

    # ---- source toggles: only the ticked source runs
    rid = S.start_run(["api"], {}, False, "manual", "padm", wait=True)
    res = q("SELECT * FROM cmdb_sync_results WHERE run_id=?", (rid,)); assert {r["source"] for r in res} == {"api"} and seen == [("api", "198.51.100.20")]
    a = q("SELECT * FROM assets WHERE id=?", (FW,), one=True); assert a["os_version"] == "PAN-OS 11.2.4" and a["serial"] == "OLD1", a
    assert "kept manual serial" in res[0]["message"] and res[0]["status"] == "updated"
    ok("Device API toggle alone: OS (auto) refreshed, hand-typed serial kept")
    rid = S.start_run(["api"], {}, True, "manual", "padm", wait=True)
    assert q("SELECT serial FROM assets WHERE id=?", (FW,), one=True)["serial"] == "NEW9"; ok("overwrite flag ON refreshes manually edited serial")
    assert S.set_field(FW, "serial", "unknown", "api", True)[0] == "same" and q("SELECT serial FROM assets WHERE id=?", (FW,), one=True)["serial"] == "NEW9"
    assert agentless.parse_ssh_identity("fortinet", "nothing useful")["version"] is None
    ok("placeholder values (unknown) never written; unparseable SSH output does not crash")
    seen.clear()
    rid = S.start_run(["ssh"], {}, False, "manual", "padm", wait=True)
    assert seen == [("ssh", "198.51.100.40")] and q("SELECT os_version FROM assets WHERE id=?", (RT,), one=True)["os_version"] == "Typed by hand 1.0"
    assert q("SELECT model FROM assets WHERE id=?", (RT,), one=True)["model"] == "VyOS"; ok("SSH toggle: empty model filled, hand-typed OS kept")
    seen.clear()
    rid = S.start_run(["snmp"], {}, False, "manual", "padm", wait=True)
    a = q("SELECT * FROM assets WHERE id=?", (SW,), one=True); assert seen == [("snmp", "198.51.100.30")] and a["os_version"] == "Cisco IOS XE 17.9" and a["serial"] == "SNMP1" and a["model"] == "C9300" and a["iface_up"] == 20
    fx = {f["k"]: f["v"] for f in S.facts(SW)}; assert fx["sysLocation"] == "Rack 4" and fx["interfaces_down"] == "4"; ok("SNMP toggle: OS/model/serial/sysLocation/interfaces")
    rid = S.start_run(["certs"], {}, False, "manual", "padm", wait=True)
    rr = q("SELECT * FROM cmdb_sync_results WHERE run_id=?", (rid,)); assert len(rr) == 1 and rr[0]["asset_id"] == FW and rr[0]["status"] == "updated"; ok("Certificates toggle: cert linkage refreshed")
    rid = S.start_run(["topology"], {}, False, "manual", "padm", wait=True)
    rr = q("SELECT * FROM cmdb_sync_results WHERE run_id=?", (rid,)); assert any("links rebuilt: 3" in (r["fields_changed"] or "") for r in rr); ok("Topology toggle: links rebuilt")

    # ---- agents: queue refresh_inventory + reconcile; pickup reconcile
    r = c.post("/cmdb/sync/run", data={"src": "agents", "csrf_token": tok(c)}, follow_redirects=False); assert r.status_code == 303
    rid = int(r.headers["location"].split("run=")[1])
    for _ in range(50):
        if q("SELECT status FROM cmdb_sync_runs WHERE id=?", (rid,), one=True)["status"] != "running" and not S._LOCK.locked(): break
        time.sleep(0.1)
    rr = q("SELECT * FROM cmdb_sync_results WHERE run_id=?", (rid,)); assert len(rr) == 1 and rr[0]["job_id"]
    j = q("SELECT * FROM patch_jobs WHERE id=?", (rr[0]["job_id"],), one=True); assert j["kind"] == "refresh_inventory" and j["status"] == "Queued"
    fx = {f["k"]: f["v"] for f in S.facts(LA)}; assert fx["hostname"] == "ut-lin" and fx["kernel"] == "6.8.0-1"
    reply = c.post("/api/agent/ingest", json={"platform": "ubuntu", "version": "2.2.0", "os": "Ubuntu 24.04.5 LTS"}, headers=H).json()
    assert reply["jobs"][0]["type"] == "refresh_inventory"
    inv2 = dict(inv, os={"family": "linux", "name": "Ubuntu 24.04.5 LTS", "version": "24.04", "kernel": "6.8.0-155", "arch": "x86_64"})
    assert c.post("/api/agent/job-result", json={"job_id": j["id"], "status": "Done", "exit_code": 0, "output": "ok", "inventory": inv2}, headers=H).status_code == 200
    rr = q("SELECT * FROM cmdb_sync_results WHERE run_id=?", (rid,), one=True); assert rr["status"] == "updated" and "kernel: 6.8.0-155" in rr["fields_changed"], rr
    assert "6.8.0-155" in q("SELECT os_version FROM assets WHERE id=?", (LA,), one=True)["os_version"]
    s = c.get(f"/cmdb/sync/runs/{rid}/status").json(); assert s["jobs"]["done"] == 1 and s["counts"]["updated"] >= 0 and s["run"]["status"] == "done"
    assert any("cmdb sync: manual run" in x["action"] for x in q("SELECT action FROM audit"))
    ok("Agents: refresh_inventory queued over the pull model, picked up, result reconciled into CMDB + status JSON; audited")

    # ---- single-asset Sync Now
    page = c.get(f"/assets/{FW}").text; assert 'action="/cmdb/' + str(FW) + '/sync"' in page and "Sync Now" in page
    seen.clear(); r = c.post(f"/cmdb/{FW}/sync", data={"csrf_token": tok(c)}, follow_redirects=False); assert r.status_code == 303
    rid = int(r.headers["location"].split("run=")[1])
    for _ in range(50):
        if q("SELECT status FROM cmdb_sync_runs WHERE id=?", (rid,), one=True)["status"] != "running" and not S._LOCK.locked(): break
        time.sleep(0.1)
    assert {r["asset_id"] for r in q("SELECT asset_id FROM cmdb_sync_results WHERE run_id=? AND asset_id IS NOT NULL", (rid,))} == {FW} and all(h == "198.51.100.20" for _k, h in seen)
    ok("Sync Now on /assets/<id> refreshes only that asset")
    assert "Sync All to CMDB" in c.get("/assets").text and "Sync All to CMDB" in c.get("/monitoring").text; ok("Sync All to CMDB entry points on CMDB + Monitoring")

    # ---- scope filter
    rid = S.start_run(["snmp", "api"], {"site": "Lab-B"}, False, "manual", "padm", wait=True)
    got = q("SELECT asset_id, source, status, message FROM cmdb_sync_results WHERE run_id=?", (rid,)); assert {r["asset_id"] for r in got} == {SW}, (got, q("SELECT * FROM cmdb_sync_runs WHERE id=?", (rid,))); ok("scope filter by site")

    # ---- single-run lock
    gate = threading.Event(); orig_api = S.RUNNERS["api"]
    S.RUNNERS["api"] = lambda a, ow, who: (gate.wait(5), ("unchanged", [], "", None))[1]
    r1 = S.start_run(["api"], {}, False, "manual", "padm"); assert r1
    assert S.start_run(["api"], {}, False, "manual", "padm") is None
    r = c.post("/cmdb/sync/run", data={"src": "api", "csrf_token": tok(c)}, follow_redirects=False); assert "already" in r.headers["location"]
    gate.set()
    for _ in range(50):
        if not S._LOCK.locked(): break
        time.sleep(0.1)
    S.RUNNERS["api"] = orig_api; assert S.start_run(["api"], {}, False, "manual", "padm", wait=True)
    ok("single-run lock: overlapping master sync refused, next run allowed after finish")

    # ---- history + CSV
    h = c.get("/cmdb/sync").text; assert "Run history" in h and f"#{r1}" in h
    r = c.get(f"/cmdb/sync/runs/{r1}.csv"); assert r.status_code == 200 and r.text.splitlines()[0].startswith("Asset,Source,Status,Fields changed") and "ut-fw" in r.text
    assert c.get("/cmdb/sync/runs/99999/status").status_code == 404
    ok("run history + CSV export")
    assert not S.sched()["enabled"]; ok("schedule still OFF at the end")
print("ALL OK")
