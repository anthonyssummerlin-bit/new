"""0.34.0 click-only agent self-update + aligned agent 2.4.0 + "Matt's Master IT Tool" branding.
Branding present and the maintainer's last name absent from app/ and docs/; Linux / macOS / Windows agents and server metadata all 2.4.0;
/monitoring/agents badges (current / remote update ready / re-run installer once / queued), admin-only + CSRF on the update endpoints, audit,
Update all outdated; agent-key authenticated script download + SHA-256 manifest; agent side: tamper / header mismatch / version mismatch /
syntax error refused with the original script untouched, atomic replace + .bak; agent_update job lifecycle; never queued automatically."""
import os, sys, tempfile, re, json, hashlib, pathlib, shutil
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = pathlib.Path(__file__).resolve().parent.parent; sys.path.insert(0, str(ROOT)); sys.path.insert(0, str(ROOT / "agent"))
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, q
from app import agents as ag, meta
import mmit_agent as A
def ok(m): print("PASS", m)

# ---- branding + scrub
assert "<small>Matt's Master IT Tool</small>" in (ROOT / "app/templates/base.html").read_text()
LAST = ("mc" + "hugh")
hits = [str(p.relative_to(ROOT)) for d in ("app", "docs", "agent", "install", "tests") for p in (ROOT / d).rglob("*")
        if p.is_file() and p.suffix not in (".pyc", ".png", ".jpg", ".gif", ".ico", ".woff", ".woff2", ".db", ".gz", ".zip") and LAST in p.read_text(errors="ignore").lower()]
hits += [f for f in ("README.md", "NOTICE", "CHANGELOG.md", "SECURITY.md") if LAST in (ROOT / f).read_text().lower()]
assert not hits, hits
ok("branding: sidebar subtitle is Matt's Master IT Tool; last name absent from app/, docs/, agent/, install/, tests/ and top-level docs")

# ---- aligned versions
ps = (ROOT / "agent/mmit-agent.ps1").read_text()
assert ag.AGENT_VERSION == "2.4.2" and A.VERSION == "2.4.2" and '$Version = "2.4.2"' in ps and ag.SELF_UPDATE_MIN == "2.4.0"
assert "mmit_agent.py" in (ROOT / "agent/install-macos.sh").read_text() and ag.AGENT_SCRIPTS["macos"] == "mmit_agent.py"
assert ag.script_version(ag.script_for("windows")[1]) == "2.4.2" and ag.script_version(ag.script_for("ubuntu")[1]) == "2.4.2"
assert (ROOT / "VERSION").read_text().strip() == meta.APP_VERSION
ok("versions: Linux / macOS / Windows agents and server AGENT_VERSION all 2.4.2; app 0.34.0")

# ---- version compare + state machine
assert ag.ver("2.4.2") > ag.ver("2.3.9") > ag.ver("2.3.0") > ag.ver("2.0.2") > ag.ver("") and ag.ver("2.10.0") > ag.ver("2.4.2") and ag.ver("2.4.2-rc1") == ag.ver("2.4.2")
assert ag.update_state({"platform": "ubuntu", "version": "2.4.2"})[0] == "current"
assert ag.update_state({"platform": "ubuntu", "version": "2.0.0"})[0] == "reinstall"
assert ag.update_state({"platform": "windows", "version": "2.3.9", "caps": '["agent_update"]'})[0] == "ready"
assert ag.update_state({"platform": "windows", "version": "2.0.2", "revoked": 1})[0] == "na" and ag.update_state({"platform": "api", "version": "1"})[0] == "na"
assert ag.update_state({"platform": "rhel", "version": "2.2.0"}, pending=True)[0] == "pending"
s, lbl, hint = ag.update_state({"platform": "ubuntu", "version": "2.2.0"}); assert lbl == "Update available (\u2192 2.4.2)" and "Re-run installer once to enable 1-click remote updates" in hint
ok("update state: current / ready (capability) / reinstall (< 2.4.0) / pending / n/a for revoked and API agents")

with TestClient(app, raise_server_exceptions=True) as c:
    from app.p4 import patching, agentupdate
    assert not hasattr(agentupdate, "tick") and not hasattr(agentupdate, "start"), "no background / startup hook may update agents"
    ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES('padm',?,'A','a@x.invalid','Admin',1)", (hashpw("Pw-12345678!x"),))
    ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES('srv1',?,'S','s@x.invalid','Server',0)", (hashpw("Pw-12345678!x"),))
    def login(cl, un):
        t = cl.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', t)
        cl.post("/login", data={"username": un, "password": "Pw-12345678!x", **({"csrf_token": m.group(1)} if m else {})})
    def tok(cl): return (re.search(r'name="csrf-token" content="([^"]+)"', cl.get("/about").text) or [None, ""])[1]
    _eid, etok = ag.new_enrollment("t", "ubuntu", "padm", 1, 20)
    def enroll(host, plat, version, caps=None):
        r = c.post("/api/agent/enroll", json={"token": etok, "hostname": host, "platform": plat, "version": version, "ip": ""}).json()
        body = {"platform": plat, "version": version, "cpu": 1, "inventory": {"os": {"family": "windows" if plat == "windows" else "linux", "name": "x"}, "packages": []}}
        if caps is not None: body["caps"] = caps
        rep = c.post("/api/agent/ingest", json=body, headers={"X-Agent-Token": r["agent_key"]}).json()
        g = q("SELECT * FROM agents WHERE asset_id=? AND revoked=0", (r["asset_id"],), one=True)
        return r["agent_key"], g, rep
    k_cur, g_cur, _ = enroll("lin-current", "ubuntu", "2.4.2", ["agent_update"])
    k_old, g_old, _ = enroll("lin-beszel", "ubuntu", "2.0.0")
    k_rdy, g_rdy, _ = enroll("lin-ready", "rhel", "2.3.9", ["agent_update"])
    k_wold, g_wold, _ = enroll("win-old", "windows", "2.0.2")
    k_wrdy, g_wrdy, _ = enroll("win-ready", "windows", "2.3.9", ["agent_update"])
    k_rev, g_rev, _ = enroll("lin-revoked", "ubuntu", "2.0.0"); ex("UPDATE agents SET revoked=1 WHERE id=?", (g_rev["id"],))
    assert json.loads(g_rdy["caps"]) == ["agent_update"] and g_old["caps"] is None
    ok("ingest stores the agent_update capability; old agents advertise none")

    with TestClient(app) as c2:
        login(c2, "srv1")
        t = c2.get("/monitoring/agents").text
        assert "/monitoring/agents/update-all" not in t and "Update agent</button>" not in t
        assert c2.post(f"/monitoring/agents/{g_rdy['id']}/update", data={"csrf_token": tok(c2)}).status_code == 403
        assert c2.post("/monitoring/agents/update-all", data={"csrf_token": tok(c2)}).status_code == 403
        assert c2.post("/patching/queue", data={"kind": "agent_update", "asset_id": g_rdy["asset_id"], "csrf_token": tok(c2)}).status_code == 400
    assert not q("SELECT 1 FROM patch_jobs WHERE kind='agent_update'")
    ok("non-admin: no update buttons; update / update-all -> 403; /patching/queue cannot queue agent_update")

    r = c.get("/monitoring/agents/update-all"); assert r.status_code in (404, 405)
    login(c, "padm")
    r = c.post(f"/monitoring/agents/{g_rdy['id']}/update", follow_redirects=False); assert r.status_code in (400, 403), r.status_code
    r = c.post("/monitoring/agents/update-all", follow_redirects=False); assert r.status_code in (400, 403)
    assert not q("SELECT 1 FROM patch_jobs WHERE kind='agent_update'"); ok("admin POST without CSRF token refused, no job queued")

    t = c.get("/monitoring/agents").text
    rows = {g["hostname"]: g for g in agentupdate.annotate(q("SELECT * FROM agents"))}
    assert rows["lin-current"]["upd_state"] == "current" and rows["lin-beszel"]["upd_state"] == "reinstall" and rows["win-old"]["upd_state"] == "reinstall"
    assert rows["lin-ready"]["upd_state"] == "ready" and rows["win-ready"]["upd_state"] == "ready" and rows["lin-revoked"]["upd_state"] == "na"
    assert t.count("Update available (\u2192 2.4.2)") == 4 and t.count("Re-run installer once to enable 1-click remote updates") >= 2 and t.count("remote update ready") == 2
    assert "Update all outdated (2)" in t and t.count("Update agent</button>") == 2 and "Agent updates are click-only" in t
    ok("/monitoring/agents: 4 outdated badges (2 remote update ready, 2 re-run installer once), none for current / revoked, Update all outdated (2)")

    r = c.post(f"/monitoring/agents/{g_old['id']}/update", data={"csrf_token": tok(c)}); assert r.status_code == 200
    assert not q("SELECT 1 FROM patch_jobs WHERE kind='agent_update'"), "pre-2.4.0 agent must not get a job it cannot run"
    c.post(f"/monitoring/agents/{g_cur['id']}/update", data={"csrf_token": tok(c)}); assert not q("SELECT 1 FROM patch_jobs WHERE kind='agent_update'")
    c.post(f"/monitoring/agents/{g_rdy['id']}/update", data={"csrf_token": tok(c)})
    j = q("SELECT * FROM patch_jobs WHERE kind='agent_update'"); assert len(j) == 1 and j[0]["asset_id"] == g_rdy["asset_id"] and j[0]["status"] == "Queued" and j[0]["requested_by"] == "padm"
    assert q("SELECT 1 FROM audit WHERE who='padm' AND action LIKE 'agent update: queued agent_update job%lin-ready%'")
    c.post(f"/monitoring/agents/{g_rdy['id']}/update", data={"csrf_token": tok(c)}); assert len(q("SELECT 1 FROM patch_jobs WHERE kind='agent_update'")) == 1
    ok("Update agent: queues one job for an eligible agent (audited, no duplicates); refuses current and pre-2.4.0 agents")
    assert "update queued" in c.get("/monitoring/agents").text
    c.post("/monitoring/agents/update-all", data={"csrf_token": tok(c)})
    js = q("SELECT asset_id FROM patch_jobs WHERE kind='agent_update' ORDER BY id"); assert [x["asset_id"] for x in js] == [g_rdy["asset_id"], g_wrdy["asset_id"]]
    assert q("SELECT 1 FROM audit WHERE action LIKE 'agent update: update all outdated -> queued 1 agent_update job%2 need the installer re-run once'")
    ok("Update all outdated: queues the remaining eligible agent only, audits the reinstall count")

    # ---- authenticated script + manifest
    assert c.get("/api/agent/script/py").status_code == 401 and c.get("/api/agent/script/py", headers={"X-Agent-Token": "agk_bogus"}).status_code == 401
    assert c.get("/api/agent/script/py", headers={"X-Agent-Token": k_rev}).status_code == 401, "revoked key refused"
    assert c.get("/api/agent/script/evil", headers={"X-Agent-Token": k_rdy}).status_code == 404
    lin = (ROOT / "agent/mmit_agent.py").read_bytes(); win = (ROOT / "agent/mmit-agent.ps1").read_bytes()
    r = c.get("/api/agent/script/py", headers={"X-Agent-Token": k_rdy}); assert r.status_code == 200 and r.content == lin
    assert r.headers["x-mmit-sha256"] == hashlib.sha256(lin).hexdigest() and r.headers["x-mmit-agent-version"] == "2.4.2" and "no-store" in r.headers["cache-control"]
    r = c.get("/api/agent/script/windows", headers={"Authorization": "Bearer " + k_wrdy}); assert r.content == win and r.headers["x-mmit-sha256"] == hashlib.sha256(win).hexdigest()
    m = c.get("/api/agent/script/windows/manifest", headers={"X-Agent-Token": k_wrdy}).json()
    assert m == {"file": "mmit-agent.ps1", "version": "2.4.2", "sha256": hashlib.sha256(win).hexdigest(), "size": len(win), "path": "/api/agent/script/windows"}
    ok("script download: agent key (X-Agent-Token or Bearer) required, revoked refused, exact bytes + X-MMIT-SHA256 + manifest")

    # ---- job delivery over the pull queue
    rep = c.post("/api/agent/ingest", json={"platform": "rhel", "version": "2.3.9", "caps": ["agent_update"]}, headers={"X-Agent-Token": k_rdy}).json()
    job = [x for x in rep["jobs"] if x["type"] == "agent_update"][0]
    assert job["sha256"] == hashlib.sha256(lin).hexdigest() and job["target_version"] == "2.4.2" and job["path"] == "/api/agent/script/py" and job["size"] == len(lin)
    rep = c.post("/api/agent/ingest", json={"platform": "windows", "version": "2.3.9"}, headers={"X-Agent-Token": k_wrdy}).json()
    wjob = [x for x in rep["jobs"] if x["type"] == "agent_update"][0]; assert wjob["path"] == "/api/agent/script/windows" and wjob["sha256"] == hashlib.sha256(win).hexdigest()
    assert q("SELECT status FROM patch_jobs WHERE id=?", (job["id"],), one=True)["status"] == "Sent"
    ok("agent_update job payload: target_version, sha256, size and platform path delivered on check-in (job -> Sent)")

    # ---- agent side (real 2.4.2 code, fetch through the authenticated endpoint)
    tmp = pathlib.Path(tempfile.mkdtemp()); sp = tmp / "mmit_agent.py"
    old = lin.replace(b'VERSION = "2.4.2"', b'VERSION = "2.3.9"'); sp.write_bytes(old)
    def fetch_ok(p):
        r = c.get(p, headers={"X-Agent-Token": k_rdy}); return r.content, r.headers.get("x-mmit-sha256", "")
    def leftovers(): return sorted(x.name for x in tmp.iterdir() if x.name != "mmit_agent.py")
    def tam(extra): return lambda p: (fetch_ok(p)[0] + extra, "")
    res = A.self_update(job, str(sp), tam(b"\n# tampered\n")); assert res["status"] == "Failed" and "SHA-256 mismatch" in res["output"] and not res.get("restart")
    assert sp.read_bytes() == old and leftovers() == []
    res = A.self_update(job, str(sp), lambda p: (fetch_ok(p)[0], "0" * 64)); assert res["status"] == "Failed" and "server header" in res["output"] and sp.read_bytes() == old
    bad = lin + b"\ndef broken(:\n"; res = A.self_update(dict(job, sha256=hashlib.sha256(bad).hexdigest()), str(sp), lambda p: (bad, ""))
    assert res["status"] == "Failed" and "syntax check" in res["output"] and sp.read_bytes() == old and leftovers() == []
    res = A.self_update(dict(job, target_version="9.9.9"), str(sp), fetch_ok); assert res["status"] == "Failed" and "version" in res["output"] and sp.read_bytes() == old
    assert A.self_update(dict(job, path="https://evil.example/x.py"), str(sp), fetch_ok)["status"] == "Refused"
    assert A.self_update(dict(job, sha256="abc"), str(sp), fetch_ok)["status"] == "Refused" and sp.read_bytes() == old and leftovers() == []
    ok("agent refuses tampered bytes, a mismatched SHA-256 header, a syntax error, a wrong version, a foreign path and a bad sha256; original script untouched, no temp left")
    A_VER = A.VERSION; A.VERSION = "2.3.9"
    try: res = A.self_update(job, str(sp), fetch_ok)
    finally: A.VERSION = A_VER
    assert res["status"] == "Done" and res["exit_code"] == 0 and res["restart"] is True and sp.read_bytes() == lin
    assert (tmp / "mmit_agent.py.bak-2.3.9").read_bytes() == old and leftovers() == ["mmit_agent.py.bak-2.3.9"] and os.stat(sp).st_mode & 0o111
    ok("agent: verified download replaces the script atomically (os.replace), keeps .bak-2.3.9, asks for a restart")

    # ---- result lifecycle
    res.pop("restart")
    assert c.post("/api/agent/job-result", json=dict(res, job_id=job["id"]), headers={"X-Agent-Token": k_rdy}).json() == {"ok": True}
    jr = q("SELECT * FROM patch_jobs WHERE id=?", (job["id"],), one=True); assert jr["status"] == "Done" and jr["exit_code"] == 0 and "Agent updated 2.3.9 -> 2.4.2" in jr["summary"]
    assert q("SELECT 1 FROM audit WHERE who='agent' AND action LIKE ?", (f"agent_update job #{job['id']}%Done%",))
    c.post("/api/agent/job-result", json={"job_id": wjob["id"], "status": "Failed", "exit_code": 2, "output": "SHA-256 mismatch"}, headers={"X-Agent-Token": k_wrdy})
    assert q("SELECT status FROM patch_jobs WHERE id=?", (wjob["id"],), one=True)["status"] == "Failed"
    c.post("/api/agent/ingest", json={"platform": "rhel", "version": "2.4.2", "caps": ["agent_update"]}, headers={"X-Agent-Token": k_rdy})
    rows = {g["hostname"]: g for g in agentupdate.annotate(q("SELECT * FROM agents"))}; assert rows["lin-ready"]["upd_state"] == "current" and rows["lin-ready"]["version"] == "2.4.2"
    assert "Agent update (click-only)" in c.get(f"/patching/jobs/{job['id']}").text
    ok("job lifecycle: Queued -> Sent -> Done (audited) / Failed; next check-in reports 2.4.2 and the badge clears")

    # ---- nothing automatic
    n = len(q("SELECT 1 FROM patch_jobs WHERE kind='agent_update'"))
    for _ in range(3): c.post("/api/agent/ingest", json={"platform": "ubuntu", "version": "2.0.0"}, headers={"X-Agent-Token": k_old})
    import app.p4 as P4
    for mod in P4.mods():
        if hasattr(mod, "tick") and mod.__name__.endswith(("cmdbsync", "patching")):
            try: mod.tick()
            except Exception: pass
    assert len(q("SELECT 1 FROM patch_jobs WHERE kind='agent_update'")) == n
    ok("check-ins and scheduler ticks never queue agent_update (click-only)")

# ---- Windows agent + Linux installer static checks
for needle in ('"agent_update" { return SelfUpdate $job $PSCommandPath }', "Get-FileHash -Algorithm SHA256", "Language.Parser]::ParseInput", "[IO.File]::Replace($tmp, $ScriptPath, $bak)",
               '$bak = "$ScriptPath.bak-$Version"', '"X-Agent-Token" = $key', 'caps = $Caps', '/api/agent/script/'):
    assert needle in ps, needle
sh = (ROOT / "agent/install-linux.sh").read_text()
assert "User=mmit-agent" in sh and "ReadWritePaths=/etc/mmit-agent /opt/mmit-agent" in sh and "ProtectSystem=strict" in sh and "NoNewPrivileges=yes" in sh
assert "install -d -m 0755 -o mmit-agent -g mmit-agent /opt/mmit-agent" in sh and "chown mmit-agent:mmit-agent /opt/mmit-agent/mmit_agent.py" in sh
helper = [l for l in sh.splitlines() if "--patch-helper" in l and l.startswith("ExecStart=")]
assert helper and all("/opt/mmit-agent" not in l and "/usr/local/lib/mmit-agent/mmit_agent_patch.py" in l for l in helper), helper
assert "install -m 0755 -o root -g root /opt/mmit-agent/mmit_agent.py /usr/local/lib/mmit-agent/mmit_agent_patch.py" in sh
ok("Windows 2.4.2 SelfUpdate (Get-FileHash, ParseInput, File.Replace + .bak); Linux unit non-root with ReadWritePaths=/opt/mmit-agent; root patch helper runs a root-owned copy")
print("ALL AGENT UPDATE PASS")
