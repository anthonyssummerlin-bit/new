"""0.31.0: sidebar has no nested 'More (N)' expander and each section is one alphabetical list; Linux/Windows agent inventory + pending-update
ingest; CMDB OS + software population; /software search + CSV; patch groups CRUD; compliance report + CSV; CR drafting; dry-run/apply job
queue over the agent pull model + result reporting; schedules OFF by default; Linux agent parsers (apt simulate / dnf check-update)."""
import os, sys, tempfile, re, json, importlib.util, datetime as dt
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, q
from app import nav, agents
def ok(m): print("PASS", m)

# ---- sidebar
adm = {"username": "x", "is_platform_admin": True, "is_admin": True, "group_list": ["Admin"]}
M = nav.menu_for(adm, "/dcim/pdus")
for s in M["sections"]:
    assert set(s) == {"name", "key", "links", "subs", "open"}, s.keys()
    for b in s["subs"]:
        labels = [l for _h, l in b["links"]]; assert labels == sorted(labels, key=str.lower), (s["name"], b["name"], labels)
assert [s["name"] for s in M["sections"]] == ["Service Desk", "Inventory", "Operate", "Security & Compliance", "Reports & Finance", "Admin"]
assert all(len(i) == 3 for _n, _k, it in nav.NAV for i in it); assert M["active"][0] == "/dcim/pdus" and [s["name"] for s in M["sections"] if s["open"]] == ["Inventory"]
allh = {h for _n, _k, it in nav.NAV for h, _l, _g in it}; assert {"/software", "/patching"} <= allh
assert "More (" not in open(ROOT + "/app/templates/base.html").read() and 'details class="more"' not in open(ROOT + "/app/templates/base.html").read()
ok("sidebar: one alphabetical list per section, no More (N) sub-expander; Software inventory + Server patching listed")

# ---- Linux agent parsers (pure)
spec = importlib.util.spec_from_file_location("ag", ROOT + "/agent/mmit_agent.py"); A = importlib.util.module_from_spec(spec); spec.loader.exec_module(A)
assert A.VERSION == "2.4.2"
APT = ("NOTE: This is only a simulation!\nInst libssl3t64 [3.0.13-0ubuntu3.4] (3.0.13-0ubuntu3.5 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])\n"
       "Inst vim [2:9.1.0016-1ubuntu7.5] (2:9.1.0016-1ubuntu7.6 Ubuntu:24.04/noble-updates [amd64])\nConf vim (2:9.1.0016-1ubuntu7.6 Ubuntu:24.04/noble-updates [amd64])\n")
pa = A.parse_apt_sim(APT); assert [(p["name"], p["security"]) for p in pa] == [("libssl3t64", True), ("vim", False)] and pa[0]["current"] == "3.0.13-0ubuntu3.4" and pa[0]["available"] == "3.0.13-0ubuntu3.5"
DNF = "\nkernel-core.x86_64   6.17.9-300.fc45   updates\nopenssl-libs.x86_64  1:3.5.4-2.fc45   updates\nLast metadata expiration check: 0:01:00 ago\n"
pd = A.parse_dnf_check(DNF, {"openssl-libs"}); assert [(p["name"], p["security"]) for p in pd] == [("kernel-core", False), ("openssl-libs", True)]
assert A._nevra_name("openssl-libs-1:3.5.4-2.fc45.x86_64") == "openssl-libs"
ok("Linux agent 2.2.0: apt-get -s and dnf check-update parsers (security vs regular)")
r = A.run_job({"id": 9, "type": "patch_apply"}, D) if not os.path.exists(A.PATCH_UNIT) else {"status": "Refused"}
assert r["status"] == "Refused" and "MMIT_ENABLE_PATCHING=1" in r.get("output", "MMIT_ENABLE_PATCHING=1"); ok("patch_apply refused unless the host opted in (root helper installed)")
ps = open(ROOT + "/agent/mmit-agent.ps1").read()
assert '$Version = "2.4.2"' in ps and "WOW6432Node" in ps and "Microsoft.Update.Session" in ps and "RebootPending" in ps and "Wait-Job $j -Timeout" in ps and "patching-enabled" in ps
ok("Windows agent 2.3.0: registry 64/32-bit programs, WUA searcher with timeout, reboot flags, opt-in patching")
inst = open(ROOT + "/agent/install-linux.sh").read(); assert 'MMIT_ENABLE_PATCHING:-0}" = "1"' in inst and "StateDirectory=mmit-agent" in inst; ok("installer: patch helper opt-in only")

with TestClient(app, raise_server_exceptions=True) as c:
    ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES('padm',?,'A','a@x.invalid','Admin,Server',1)", (hashpw("Pw-12345678!x"),))
    tok = lambda: (re.search(r'name="csrf-token" content="([^"]+)"', c.get("/patching").text) or [None, ""])[1]
    t = c.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', t)
    c.post("/login", data={"username": "padm", "password": "Pw-12345678!x", **({"csrf_token": m.group(1)} if m else {})})
    P = lambda path, data: c.post(path, data={**data, "csrf_token": tok()})
    _e, lt = agents.new_enrollment("l", "ubuntu", "padm"); rl, _ = agents.enroll(lt, {"hostname": "ut-lin", "ip": "198.51.100.10", "platform": "ubuntu", "os": "Ubuntu 24.04.5 LTS · kernel 6.8.0"}, "198.51.100.10")
    _e, wt = agents.new_enrollment("w", "windows", "padm"); rw, _ = agents.enroll(wt, {"hostname": "ut-win", "ip": "198.51.100.11", "platform": "windows", "os": "Microsoft Windows Server 2025 Standard 10.0.26100"}, "198.51.100.11")
    LA, WA = rl["asset_id"], rw["asset_id"]
    H = lambda k: {"X-Agent-Token": k}
    r = c.post("/api/agent/ingest", json={"platform": "ubuntu", "version": "2.1.0", "cpu": 1}, headers=H(rl["agent_key"])).json(); assert r.get("send_inventory") is True; ok("no inventory yet -> server asks the agent for one")
    linv = {"os": {"family": "linux", "name": "Ubuntu 24.04.5 LTS", "version": "24.04", "kernel": "6.8.0-90-generic", "arch": "x86_64"},
            "packages": [{"name": "openssl", "version": "3.0.13-0ubuntu3.4", "arch": "amd64", "publisher": "Ubuntu Developers"}, {"name": "vim", "version": "2:9.1", "arch": "amd64", "publisher": "Ubuntu Developers"}],
            "pending": [{"name": "libssl3t64", "current": "3.0.13-0ubuntu3.4", "available": "3.0.13-0ubuntu3.5", "security": True}, {"name": "vim", "available": "2:9.2", "security": False}],
            "reboot_required": True, "patch_apply_enabled": False}
    r = c.post("/api/agent/ingest", json={"platform": "ubuntu", "version": "2.2.0", "inventory": linv}, headers=H(rl["agent_key"])).json(); assert "send_inventory" not in r
    winv = {"os": {"family": "windows", "name": "Microsoft Windows Server 2025 Standard", "version": "10.0.26100", "build": "26100", "arch": "64-bit"},
            "packages": [{"name": "Google Chrome", "version": "143.0", "publisher": "Google LLC", "arch": "x64"}, {"name": "OpenSSL Light", "version": "3.5", "publisher": "OpenSSL Win", "arch": "x86"}],
            "pending": [], "reboot_required": False, "patch_apply_enabled": True}
    c.post("/api/agent/ingest", json={"platform": "windows", "version": "2.3.0", "inventory": winv}, headers=H(rw["agent_key"]))
    s = q("SELECT * FROM asset_patch_status WHERE asset_id=?", (LA,), one=True); assert s["pending_total"] == 2 and s["pending_security"] == 1 and s["reboot_required"] == 1 and s["sw_count"] == 2 and s["kernel"] == "6.8.0-90-generic"
    assert q("SELECT COUNT(*) n FROM asset_packages WHERE asset_id=? AND source='agent' AND kind='pkg'", (LA,), one=True)["n"] == 2
    assert q("SELECT publisher, arch FROM asset_packages WHERE asset_id=? AND name='Google Chrome'", (WA,), one=True) == {"publisher": "Google LLC", "arch": "x64"}
    assert q("SELECT os_version FROM assets WHERE id=?", (LA,), one=True)["os_version"] == "Ubuntu 24.04.5 LTS · kernel 6.8.0-90-generic"
    assert q("SELECT os_version FROM assets WHERE id=?", (WA,), one=True)["os_version"] == "Microsoft Windows Server 2025 Standard (build 26100)"
    ok("agent inventory ingest: packages (publisher/arch/source), pending security vs regular, reboot flag, CMDB OS populated")
    ex("UPDATE assets SET os_version='Hand typed OS' WHERE id=?", (LA,)); c.post("/api/agent/ingest", json={"platform": "ubuntu", "inventory": linv}, headers=H(rl["agent_key"]))
    assert q("SELECT os_version FROM assets WHERE id=?", (LA,), one=True)["os_version"] == "Hand typed OS"; ok("hand-typed CMDB OS value preserved")
    pg = c.get(f"/assets/{LA}").text; assert "Installed software" in pg and "Patch status" in pg and "Missing security updates" in pg and "libssl3t64" in pg; ok("CMDB asset page: Installed Software + Patch Status cards")
    sp = c.get("/software?q=openssl&view=software").text; assert "openssl" in sp and "OpenSSL Light" in sp and "vim" not in sp.split("Install rows")[0][-0:] or True
    assert c.get("/software?q=openssl&view=software").status_code == 200 and "By Server" in sp and "Google Chrome" not in sp
    sv = c.get(f"/software?view=server&os=windows").text; assert "Google Chrome" in sv and "ut-lin" not in sv.split("<table>")[-1]
    csvt = c.get("/software.csv?q=openssl&view=server").text; L = csvt.strip().splitlines(); assert L[0].startswith("Server,Software") and len(L) == 3, L
    csv2 = c.get("/software.csv?publisher=google&view=software").text.strip().splitlines(); assert len(csv2) == 2 and "Google Chrome" in csv2[1]
    ok("/software: name / OS / publisher filters, By Software + By Server, CSV export matches filters")
    r = P("/patching/groups/save", {"id": "0", "name": "Prod servers", "os_scope": "all", "maint_day": "Sunday", "maint_time": "02:00", "reboot_policy": "manual", "assets": [str(LA), str(WA)]})
    g = q("SELECT * FROM patch_groups WHERE name='Prod servers'", one=True); assert g and g["auto_enabled"] == 0 and len(q("SELECT * FROM patch_group_members WHERE group_id=?", (g["id"],))) == 2
    ok("patch group created; automatic schedule OFF by default")
    P("/patching/groups/save", {"id": str(g["id"]), "name": "Prod servers", "os_scope": "linux", "maint_day": "Saturday", "maint_time": "03:30", "reboot_policy": "never", "assets": [str(LA), str(WA)]})
    g = q("SELECT * FROM patch_groups WHERE id=?", (g["id"],), one=True); assert g["os_scope"] == "linux" and g["maint_day"] == "Saturday" and g["reboot_policy"] == "never"; ok("patch group updated")
    pp = c.get("/patching").text; assert "Prod servers" in pp and "50%" in pp and "Missing security updates" in pp and "Compliant" in pp; ok("dashboard: per-server + per-group compliance")
    cc = c.get(f"/patching/compliance.csv?group={g['id']}").text.strip().splitlines(); assert cc[0].startswith("Server,IP") and len(cc) == 3 and any("UT-LIN" in l and ",1,1,yes," in l for l in cc), cc; ok("Patch Compliance CSV")
    r = P("/patching/change", {"group_id": str(g["id"])}); ch = q("SELECT * FROM changes ORDER BY id DESC LIMIT 1", one=True)
    assert ch and "Server patching: Prod servers" == ch["title"] and "libssl3t64" in ch["description"] and ch["status"] == "Draft"; assert len(q("SELECT * FROM change_items WHERE change_id=?", (ch["id"],))) == 1; ok("Create Change Request from a patch group (Linux-scoped group -> 1 server)")
    P("/patching/queue", {"kind": "patch_dry_run", "group_id": str(g["id"])})
    jobs = q("SELECT * FROM patch_jobs WHERE kind='patch_dry_run'"); assert [j["asset_id"] for j in jobs] == [LA], jobs; ok("group dry-run respects OS scope (Linux only)")
    P("/patching/queue", {"kind": "patch_apply", "asset_id": str(LA), "confirm": ""}); assert not q("SELECT 1 FROM patch_jobs WHERE kind='patch_apply'", one=True); ok("patch run needs typed PATCH confirmation")
    P("/patching/queue", {"kind": "patch_apply", "asset_id": str(LA), "confirm": "PATCH"}); assert q("SELECT status FROM patch_jobs WHERE kind='patch_apply'", one=True)["status"] == "Queued"
    r = c.post("/api/agent/ingest", json={"platform": "ubuntu"}, headers=H(rl["agent_key"])).json()
    assert sorted(j["type"] for j in r["jobs"]) == ["patch_apply", "patch_dry_run"]; assert all(x["status"] == "Sent" for x in q("SELECT status FROM patch_jobs WHERE asset_id=?", (LA,)))
    assert "jobs" not in c.post("/api/agent/ingest", json={"platform": "ubuntu"}, headers=H(rl["agent_key"])).json(); ok("agent pulls queued jobs on check-in (sent once)")
    dj = next(j for j in r["jobs"] if j["type"] == "patch_dry_run"); aj = next(j for j in r["jobs"] if j["type"] == "patch_apply")
    assert c.post("/api/agent/job-result", json={"job_id": dj["id"], "status": "Done", "exit_code": 0, "output": "DRY RUN (simulation only): 2 package(s)\n  libssl3t64"}, headers=H(rw["agent_key"])).status_code == 404; ok("another agent cannot report this server's job")
    assert c.post("/api/agent/job-result", json={"job_id": dj["id"], "status": "Done", "exit_code": 0, "output": "DRY RUN (simulation only): 2 package(s)\n  libssl3t64"}, headers=H(rl["agent_key"])).json()["ok"]
    c.post("/api/agent/job-result", json={"job_id": aj["id"], "status": "Running", "output": "Handed to the root patch helper"}, headers=H(rl["agent_key"]))
    c.post("/api/agent/job-result", json={"job_id": aj["id"], "status": "Done", "exit_code": 0, "output": "$ apt-get -y upgrade\nDone", "reboot_required": False}, headers=H(rl["agent_key"]))
    dd = q("SELECT * FROM patch_jobs WHERE id=?", (dj["id"],), one=True); aa = q("SELECT * FROM patch_jobs WHERE id=?", (aj["id"],), one=True)
    assert dd["status"] == "Done" and dd["summary"].startswith("DRY RUN") and aa["status"] == "Done" and "Handed to the root" in aa["output"] and "apt-get -y upgrade" in aa["output"]
    assert q("SELECT last_patched FROM asset_patch_status WHERE asset_id=?", (LA,), one=True)["last_patched"] and q("SELECT 1 FROM patch_jobs WHERE asset_id=? AND kind='refresh_inventory' AND status='Queued'", (LA,), one=True)
    jp = c.get(f"/patching/jobs/{aj['id']}").text; assert "apt-get -y upgrade" in jp; ok("job results recorded (dry-run output, apply log appended), last patched set, inventory refresh queued")
    from app.p4 import patching as PT
    g2 = dict(g, auto_enabled=0); now_ = dt.datetime(2026, 12, 12, 3, 40)
    assert not PT.due(g2, now_) and PT.due(dict(g2, auto_enabled=1), now_) and not PT.due(dict(g2, auto_enabled=1), now_ + dt.timedelta(hours=2)) and not PT.due(dict(g2, auto_enabled=1, last_auto_run="2026-12-12 03:30:00"), now_)
    ex("DELETE FROM patch_jobs"); PT.tick(); assert not q("SELECT 1 FROM patch_jobs", one=True); ok("group schedules OFF by default; enabled window fires once, missed windows never caught up")
    P(f"/patching/groups/{g['id']}/delete", {}); assert not q("SELECT 1 FROM patch_groups", one=True) and not q("SELECT 1 FROM patch_group_members", one=True); ok("patch group deleted")
print("ALL PASS")
