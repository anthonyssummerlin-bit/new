"""Server patching (Windows & Linux) + agent software inventory (0.31.0).

Data comes from the MMIT agent over outbound HTTPS 443 (Linux agent 2.2.0, Windows agent 2.3.0): OS details, installed software,
pending updates (security vs regular) and the reboot-required flag. Installed software lands in asset_packages (the same table the
credentialed scanner fills; agent rows carry source='agent', publisher and arch) so CVE, license and SBOM views keep one inventory.

Patch jobs use a pull model: MMIT queues a job, the agent picks it up on its next check-in (no inbound port on the server) and posts the
result to /api/agent/job-result. Job types: refresh_inventory, patch_dry_run (simulate only) and patch_apply (admin-triggered, or an
opt-in group schedule; the host must also opt in at agent install with MMIT_ENABLE_PATCHING=1). Group schedules are OFF by default and a
missed window is never caught up. Network-device patching lives in netpatch.py (/netpatch)."""
import csv, io, json, datetime as dt
from fastapi import APIRouter, Request, Depends, HTTPException, Header, Form
from fastapi.responses import HTMLResponse, Response
from ..db import q, ex, now, conn
from ..main import user, require, render, audit
from ..main_p2 import go
from . import tenancy as ten

router = APIRouter()
SCHEMA = """
CREATE TABLE IF NOT EXISTS asset_patch_status(asset_id INTEGER PRIMARY KEY, os_family TEXT, os_name TEXT, os_version TEXT, os_build TEXT, kernel TEXT, arch TEXT,
  sw_count INTEGER DEFAULT 0, pending_total INTEGER DEFAULT 0, pending_security INTEGER DEFAULT 0, pending_json TEXT DEFAULT '[]', pending_error TEXT,
  reboot_required INTEGER DEFAULT 0, patch_apply_enabled INTEGER DEFAULT 0, last_checked TEXT, last_inventory TEXT, last_patched TEXT);
CREATE TABLE IF NOT EXISTS patch_groups(id INTEGER PRIMARY KEY, org_id INTEGER, name TEXT NOT NULL, description TEXT, os_scope TEXT DEFAULT 'all',
  maint_day TEXT DEFAULT 'Sunday', maint_time TEXT DEFAULT '02:00', reboot_policy TEXT DEFAULT 'manual', auto_enabled INTEGER DEFAULT 0,
  last_auto_run TEXT, created TEXT, updated TEXT, who TEXT);
CREATE TABLE IF NOT EXISTS patch_group_members(group_id INTEGER, asset_id INTEGER, PRIMARY KEY(group_id, asset_id));
CREATE TABLE IF NOT EXISTS patch_jobs(id INTEGER PRIMARY KEY, asset_id INTEGER, group_id INTEGER, kind TEXT, status TEXT DEFAULT 'Queued', reboot_policy TEXT,
  requested_by TEXT, created TEXT, sent TEXT, finished TEXT, change_id INTEGER, exit_code INTEGER, summary TEXT, output TEXT);
CREATE INDEX IF NOT EXISTS idx_patch_jobs_asset ON patch_jobs(asset_id, status);
"""
JOB_KINDS = {"agent_update": "Agent update (click-only)", "patch_apply": "Patch run (install updates)", "patch_dry_run": "Dry-run / preview", "refresh_inventory": "Refresh inventory"}
PATCH_PAGE_KINDS = ("patch_apply", "patch_dry_run", "refresh_inventory")   # agent_update is queued only from /monitoring/agents (admins)
OS_SCOPES = {"all": "All (Linux + Windows)", "linux": "Linux", "windows": "Windows"}
REBOOT = {"never": "Never reboot", "manual": "Prompt / manual", "reboot_if_required": "Reboot if required"}   # labels alphabetical
DAYS = ("Friday", "Monday", "Saturday", "Sunday", "Thursday", "Tuesday", "Wednesday")                    # alphabetical
WEEKDAY = {"Monday": 0, "Tuesday": 1, "Wednesday": 2, "Thursday": 3, "Friday": 4, "Saturday": 5, "Sunday": 6}


def migrate():
    with conn() as c:
        cols = [r[1] for r in c.execute("PRAGMA table_info(asset_packages)")]
        if cols:
            for col in ("publisher", "arch", "source"):
                if col not in cols: c.execute(f"ALTER TABLE asset_packages ADD COLUMN {col} TEXT")


def _s(v, n=200): return str(v if v is not None else "")[:n]


# ---------------------------------------------------------------- agent ingest
def record_inventory(aid, inv, platform=""):
    """Store an agent inventory: software into asset_packages, OS + pending updates into asset_patch_status, OS fields into the CMDB
    asset (only when empty or still the agent's own earlier value; hand-typed values stay)."""
    if not isinstance(inv, dict): return 0
    osd = inv.get("os") if isinstance(inv.get("os"), dict) else {}
    fam = "windows" if (osd.get("family") == "windows" or platform == "windows") else "linux"
    kind = "sw" if fam == "windows" else "pkg"
    pk = [p for p in (inv.get("packages") or []) if isinstance(p, dict) and p.get("name")][:20000]
    t = now()
    if isinstance(inv.get("packages"), list):
        with conn() as c:
            c.execute("DELETE FROM asset_packages WHERE asset_id=? AND kind=?", (aid, kind))
            c.executemany("INSERT OR REPLACE INTO asset_packages(asset_id,name,version,kind,last_seen,publisher,arch,source) VALUES(?,?,?,?,?,?,?,?)",
                          [(aid, _s(p["name"], 200), _s(p.get("version"), 100), kind, t, _s(p.get("publisher"), 120), _s(p.get("arch"), 20), "agent") for p in pk])
    pend = [p for p in (inv.get("pending") or []) if isinstance(p, dict)][:5000]
    pend = [{"name": _s(p.get("name"), 200), "current": _s(p.get("current"), 100), "available": _s(p.get("available"), 120),
             "security": bool(p.get("security")), "kb": _s(p.get("kb"), 60), "source": _s(p.get("source"), 120)} for p in pend]
    sec = sum(1 for p in pend if p["security"])
    row = dict(os_family=fam, os_name=_s(osd.get("name"), 120), os_version=_s(osd.get("version"), 60), os_build=_s(osd.get("build"), 40),
               kernel=_s(osd.get("kernel"), 80), arch=_s(osd.get("arch"), 30), sw_count=len(pk), pending_total=len(pend), pending_security=sec,
               pending_json=json.dumps(pend), pending_error=_s(inv.get("pending_error"), 200), reboot_required=1 if inv.get("reboot_required") else 0,
               patch_apply_enabled=1 if inv.get("patch_apply_enabled") else 0, last_checked=t, last_inventory=t)
    cols = list(row)
    ex(f"INSERT INTO asset_patch_status(asset_id,{','.join(cols)}) VALUES(?,{','.join('?' * len(cols))}) ON CONFLICT(asset_id) DO UPDATE SET "
       + ", ".join(f"{k}=excluded.{k}" for k in cols), tuple([aid] + [row[k] for k in cols]))
    # CMDB: OS string follows the agent unless an engineer typed something else
    full = row["os_name"] + (f" (build {row['os_build']})" if row["os_build"] else (f" · kernel {row['kernel']}" if row["kernel"] and fam == "linux" else ""))
    a = q("SELECT os_version FROM assets WHERE id=?", (aid,), one=True)
    if a is not None and full.strip():
        cur = a.get("os_version") or ""
        prev = (q("SELECT os FROM agents WHERE asset_id=? AND revoked=0 ORDER BY id DESC LIMIT 1", (aid,), one=True) or {}).get("os") or ""
        from . import cmdbsync
        if not cur or cur == prev or cur.startswith(row["os_name"]) or cur.startswith(prev.split(" · ")[0] if prev else "\x00") or cmdbsync.is_auto(aid, "os_version", cur):
            ex("UPDATE assets SET os_version=? WHERE id=?", (full[:80], aid)); cmdbsync.record_auto(aid, "os_version", full[:80], "agent")
    return len(pk)


def agent_reply(aid):
    """Extra keys for the ingest reply: queued jobs for this asset (marked Sent) and a one-off inventory request."""
    out = {}
    jobs = q("SELECT id, kind, reboot_policy FROM patch_jobs WHERE asset_id=? AND status='Queued' ORDER BY id LIMIT 5", (aid,))
    if jobs:
        ex(f"UPDATE patch_jobs SET status='Sent', sent=? WHERE id IN ({','.join(str(int(j['id'])) for j in jobs)})", (now(),))
        out["jobs"] = [dict({"id": j["id"], "type": j["kind"], "reboot_policy": j["reboot_policy"] or "manual"}, **(_update_payload(aid) if j["kind"] == "agent_update" else {}))
                       for j in jobs]
    if not q("SELECT last_inventory FROM asset_patch_status WHERE asset_id=? AND last_inventory IS NOT NULL", (aid,), one=True):
        out["send_inventory"] = True
    return out


def _update_payload(aid):
    """agent_update job body: where to fetch the script (agent-key authenticated) plus the version and SHA-256 the agent must verify."""
    from .. import agents
    g = q("SELECT platform FROM agents WHERE asset_id=? AND revoked=0 ORDER BY id DESC LIMIT 1", (aid,), one=True) or {}
    sc = agents.script_for(g.get("platform"))
    if not sc: return {"error": "no MMIT agent script for this platform"}
    _f, data, sha = sc
    plat = "windows" if g.get("platform") == "windows" else "py"
    return {"target_version": agents.script_version(data) or agents.AGENT_VERSION, "sha256": sha, "size": len(data), "path": f"/api/agent/script/{plat}"}


def record_result(aid, body):
    jid = int(body.get("job_id") or 0)
    j = q("SELECT * FROM patch_jobs WHERE id=? AND asset_id=?", (jid, aid), one=True)
    if not j: return False
    st = body.get("status") if body.get("status") in ("Done", "Failed", "Refused", "Running") else "Failed"
    outp = _s(body.get("output"), 400000)
    if isinstance(body.get("inventory"), dict): record_inventory(aid, body["inventory"])
    first = (outp.splitlines() or [""])[0][:300]
    ex("UPDATE patch_jobs SET status=?, finished=?, exit_code=?, summary=?, output=CASE WHEN ? THEN COALESCE(output,'') || char(10) || ? ELSE ? END WHERE id=?",
       (st, None if st == "Running" else now(), body.get("exit_code") if isinstance(body.get("exit_code"), int) else None, first,
        1 if st != "Running" and j["status"] == "Running" else 0, outp, outp, jid))
    if j["kind"] == "patch_apply" and st == "Done":
        ex("UPDATE asset_patch_status SET last_patched=?, reboot_required=? WHERE asset_id=?", (now(), 1 if body.get("reboot_required") else 0, aid))
        queue(aid, "refresh_inventory", "agent", None)
    if j["kind"] == "agent_update" and st in ("Done", "Failed", "Refused"):
        ex("INSERT INTO audit(ts,who,action) VALUES(?,?,?)", (now(), "agent", f"agent_update job #{jid} asset {aid}: {st} - {first[:200]}"))
    if j["kind"] == "refresh_inventory" and st == "Done":
        try:
            from . import cmdbsync; cmdbsync.on_agent_refresh(aid, jid)
        except Exception: pass
    return True


@router.post("/api/agent/job-result")
async def job_result(request: Request, x_agent_token: str = Header(...)):
    from .. import agents
    body = await request.json()
    _g, aid = agents.auth(x_agent_token, request.client.host if request.client else None, None)
    if not aid: raise HTTPException(401, "bad or revoked agent key")
    if not isinstance(body, dict) or not record_result(aid, body): raise HTTPException(404, "no such job for this agent")
    return {"ok": True}


# ---------------------------------------------------------------- queries
def compliant(r):
    if not r or not r.get("last_checked"): return None
    return int(r.get("pending_security") or 0) == 0


def servers(group_id=0, os_family=""):
    """Server assets with an agent or inventory, alphabetical, with patch status + groups (tenant-scoped by the DB hook)."""
    rows = q("""SELECT a.id, a.name, a.ip, a.os_version, a.org_id, s.os_family, s.os_name, s.kernel, s.arch, s.sw_count, s.pending_total, s.pending_security,
                s.reboot_required, s.patch_apply_enabled, s.last_checked, s.last_patched, s.pending_error,
                (SELECT version FROM agents g WHERE g.asset_id=a.id AND g.revoked=0 ORDER BY g.id DESC LIMIT 1) agent_version
                FROM assets a LEFT JOIN asset_patch_status s ON s.asset_id=a.id
                WHERE s.asset_id IS NOT NULL OR a.id IN (SELECT asset_id FROM agents WHERE revoked=0) ORDER BY lower(a.name)""")
    gm = {}
    for m in q("SELECT m.asset_id, g.id, g.name FROM patch_group_members m JOIN patch_groups g ON g.id=m.group_id ORDER BY lower(g.name)"):
        gm.setdefault(m["asset_id"], []).append({"id": m["id"], "name": m["name"]})
    out = []
    for r in rows:
        r["groups"] = gm.get(r["id"], [])
        if group_id and not any(g["id"] == group_id for g in r["groups"]): continue
        if not r.get("os_family"): r["os_family"] = "windows" if "windows" in (r.get("os_version") or "").lower() else "linux"
        if os_family and r["os_family"] != os_family: continue
        r["compliant"] = compliant(r); r["pending_regular"] = max(0, int(r.get("pending_total") or 0) - int(r.get("pending_security") or 0))
        out.append(r)
    return out


def group_stats(rows):
    chk = [r for r in rows if r["compliant"] is not None]
    return {"servers": len(rows), "checked": len(chk), "compliant": sum(1 for r in chk if r["compliant"]),
            "pct": round(100 * sum(1 for r in chk if r["compliant"]) / len(chk)) if chk else None,
            "pending_security": sum(int(r.get("pending_security") or 0) for r in rows), "pending_regular": sum(r["pending_regular"] for r in rows),
            "reboot": sum(1 for r in rows if r.get("reboot_required"))}


def asset_card(aid):
    """Asset page: patch status + installed software summary."""
    s = q("SELECT * FROM asset_patch_status WHERE asset_id=?", (aid,), one=True)
    sw = q("SELECT name, version, publisher, arch, kind, source, last_seen FROM asset_packages WHERE asset_id=? AND kind IN ('pkg','sw') ORDER BY lower(name) LIMIT 25", (aid,))
    n = (q("SELECT COUNT(*) n FROM asset_packages WHERE asset_id=? AND kind IN ('pkg','sw')", (aid,), one=True) or {}).get("n", 0)
    if not s and not n: return None
    pend = json.loads(s["pending_json"] or "[]") if s else []
    groups = q("SELECT g.id, g.name FROM patch_group_members m JOIN patch_groups g ON g.id=m.group_id WHERE m.asset_id=? ORDER BY lower(g.name)", (aid,))
    jobs = q("SELECT id, kind, status, created, finished, summary FROM patch_jobs WHERE asset_id=? ORDER BY id DESC LIMIT 5", (aid,))
    return {"s": s, "sw": sw, "n": n, "pending": sorted(pend, key=lambda p: (not p["security"], p["name"].lower()))[:50], "compliant": compliant(s),
            "groups": groups, "jobs": jobs}


JINJA = {"patch_card": asset_card, "patch_job_kinds": JOB_KINDS}


def _sw_filters(p):
    return {k: (p.get(k) or "").strip() for k in ("q", "name", "asset", "group", "os", "publisher", "view")}


def software_rows(f, limit=5000):
    sql = ("SELECT p.asset_id, a.name aname, p.name, p.version, COALESCE(p.publisher,'') publisher, COALESCE(p.arch,'') arch, p.kind, COALESCE(p.source,'scan') source, p.last_seen, "
           "CASE WHEN p.kind='sw' THEN 'windows' ELSE 'linux' END os_family FROM asset_packages p JOIN assets a ON a.id=p.asset_id WHERE p.kind IN ('pkg','sw')")
    args = []
    if f.get("q"): sql += " AND lower(p.name) LIKE ?"; args.append("%" + f["q"].lower() + "%")
    if f.get("name"): sql += " AND p.name=?"; args.append(f["name"])
    if f.get("asset", "").isdigit(): sql += " AND p.asset_id=?"; args.append(int(f["asset"]))
    if f.get("group", "").isdigit(): sql += " AND p.asset_id IN (SELECT asset_id FROM patch_group_members WHERE group_id=?)"; args.append(int(f["group"]))
    if f.get("os") in ("linux", "windows"): sql += " AND p.kind=?"; args.append("sw" if f["os"] == "windows" else "pkg")
    if f.get("publisher"): sql += " AND lower(COALESCE(p.publisher,'')) LIKE ?"; args.append("%" + f["publisher"].lower() + "%")
    return q(sql + f" ORDER BY lower(p.name), p.version, lower(a.name) LIMIT {int(limit)}", tuple(args))


def by_software(rows):
    g = {}
    for r in rows:
        k = (r["name"], r["version"])
        e = g.setdefault(k, {"name": r["name"], "version": r["version"], "publisher": r["publisher"], "os_family": r["os_family"], "servers": set()})
        e["servers"].add(r["aname"])
    out = [dict(e, count=len(e["servers"]), servers=sorted(e["servers"], key=str.lower)) for e in g.values()]
    return sorted(out, key=lambda e: (e["name"].lower(), e["version"]))


def _groups_for_filter(): return q("SELECT id, name FROM patch_groups ORDER BY lower(name)")


def _assets_with_sw(): return q("SELECT DISTINCT a.id, a.name FROM assets a JOIN asset_packages p ON p.asset_id=a.id WHERE p.kind IN ('pkg','sw') ORDER BY lower(a.name)")


@router.get("/software", response_class=HTMLResponse)
def software(request: Request, u=Depends(user)):
    f = _sw_filters(request.query_params); view = f["view"] if f["view"] in ("software", "server") else "software"
    rows = software_rows(f)
    return render(request, "software.html", u, f=f, view=view, rows=rows if view == "server" else [], titles=by_software(rows) if view == "software" else [],
                  total=len(rows), capped=len(rows) >= 5000, pgroups=_groups_for_filter(), assets=_assets_with_sw(),
                  qs=str(request.query_params))


@router.get("/software.csv")
def software_csv(request: Request, u=Depends(user)):
    f = _sw_filters(request.query_params); rows = software_rows(f, limit=200000)
    b = io.StringIO(); w = csv.writer(b)
    if f["view"] == "software":
        w.writerow(["Software", "Version", "Publisher", "OS family", "Install count", "Servers"])
        for e in by_software(rows): w.writerow([e["name"], e["version"], e["publisher"], e["os_family"], e["count"], "; ".join(e["servers"])])
    else:
        w.writerow(["Server", "Software", "Version", "Publisher", "Arch", "OS family", "Source", "Last seen"])
        for r in rows: w.writerow([r["aname"], r["name"], r["version"], r["publisher"], r["arch"], r["os_family"], r["source"], r["last_seen"]])
    audit(u, f"software inventory CSV export ({len(rows)} rows)")
    return Response(b.getvalue(), media_type="text/csv; charset=utf-8", headers={"Content-Disposition": "attachment; filename=software-inventory.csv", "Cache-Control": "no-store"})


# ---------------------------------------------------------------- patching pages
VIEW = ("Server", "ISSO", "Network", "Auditor", "PM")
def _can_write(u): return u.get("is_platform_admin") or u.get("is_admin") or "Server" in (u.get("group_list") or [])


def _asset_for_write(u, aid):
    a = q("SELECT id, name, org_id FROM assets WHERE id=?", (aid,), one=True)
    if not a: raise HTTPException(404, "Not found")
    if not u.get("is_platform_admin"): ten.require_org_access(u, a.get("org_id"), write=True)
    return a


def _group(u, gid, write=False):
    g = q("SELECT * FROM patch_groups WHERE id=?", (gid,), one=True)
    ten.object_or_404(g)
    if write and not u.get("is_platform_admin"): ten.owned_write(u, g.get("org_id"))
    return g


def _members(gid): return [r["asset_id"] for r in q("SELECT asset_id FROM patch_group_members WHERE group_id=?", (gid,))]


@router.get("/patching", response_class=HTMLResponse)
def patching(request: Request, msg: str = "", group: int = 0, os: str = "", u=Depends(user)):
    require(u, *VIEW)
    rows = servers(group, os if os in ("linux", "windows") else "")
    groups = q("SELECT * FROM patch_groups ORDER BY lower(name)")
    allrows = servers()
    for g in groups:
        mem = set(_members(g["id"])); g["stats"] = group_stats([r for r in allrows if r["id"] in mem])
    jobs = q("SELECT j.*, a.name aname, g.name gname FROM patch_jobs j LEFT JOIN assets a ON a.id=j.asset_id LEFT JOIN patch_groups g ON g.id=j.group_id ORDER BY j.id DESC LIMIT 50")
    return render(request, "patching.html", u, rows=rows, stats=group_stats(rows), pgroups=groups, jobs=jobs, msg=msg, fgroup=group, fos=os,
                  can_write=_can_write(u), kinds=JOB_KINDS, reboot=REBOOT, scopes=OS_SCOPES, days=DAYS, orgs=ten.writable_orgs(u), edit=None, members=set(), all_servers=allrows)


@router.get("/patching/groups/{gid}", response_class=HTMLResponse)
def group_edit(request: Request, gid: int, u=Depends(user)):
    require(u, *VIEW)
    g = _group(u, gid) if gid else {"id": 0, "name": "", "description": "", "os_scope": "all", "maint_day": "Sunday", "maint_time": "02:00", "reboot_policy": "manual", "auto_enabled": 0, "org_id": None}
    return render(request, "patching.html", u, edit=g, members=set(_members(gid)) if gid else set(), all_servers=servers(), can_write=_can_write(u),
                  reboot=REBOOT, scopes=OS_SCOPES, days=DAYS, orgs=ten.writable_orgs(u), rows=[], pgroups=[], jobs=[], stats=None, msg="", kinds=JOB_KINDS, fgroup=0, fos="")


@router.post("/patching/groups/save")
async def group_save(request: Request, u=Depends(user)):
    require(u, "Server")
    f = await request.form(); gid = int(f.get("id") or 0)
    name = (f.get("name") or "").strip()[:80]
    if not name: return go("/patching/groups/0", "Group name is required")
    vals = dict(name=name, description=(f.get("description") or "").strip()[:500], os_scope=f.get("os_scope") if f.get("os_scope") in OS_SCOPES else "all",
                maint_day=f.get("maint_day") if f.get("maint_day") in DAYS else "Sunday",
                maint_time=(f.get("maint_time") or "02:00")[:5] if len(f.get("maint_time") or "") >= 4 else "02:00",
                reboot_policy=f.get("reboot_policy") if f.get("reboot_policy") in REBOOT else "manual",
                auto_enabled=1 if f.get("auto_enabled") == "1" else 0, updated=now(), who=u["username"])
    if gid:
        g = _group(u, gid, write=True)
        ex(f"UPDATE patch_groups SET {', '.join(k + '=?' for k in vals)} WHERE id=?", tuple(list(vals.values()) + [gid]))
    else:
        oid = ten.target_org(u, f.get("org_id") or "")
        gid = ex(f"INSERT INTO patch_groups({', '.join(vals)}, org_id, created) VALUES({','.join('?' * (len(vals) + 2))})", tuple(list(vals.values()) + [oid, now()]))
    ids = []
    for x in f.getlist("assets"):
        if str(x).isdigit():
            a = q("SELECT id FROM assets WHERE id=?", (int(x),), one=True)
            if a: ids.append(a["id"])
    ex("DELETE FROM patch_group_members WHERE group_id=?", (gid,))
    for a in ids: ex("INSERT OR IGNORE INTO patch_group_members(group_id, asset_id) VALUES(?,?)", (gid, a))
    audit(u, f"patch group #{gid} '{name}' saved ({len(ids)} servers, schedule {'ON' if vals['auto_enabled'] else 'off'})")
    return go("/patching", f"Patch group '{name}' saved ({len(ids)} servers)")


@router.post("/patching/groups/{gid}/delete")
def group_delete(gid: int, u=Depends(user)):
    require(u, "Server"); g = _group(u, gid, write=True)
    ex("DELETE FROM patch_group_members WHERE group_id=?", (gid,)); ex("DELETE FROM patch_groups WHERE id=?", (gid,))
    audit(u, f"patch group #{gid} '{g['name']}' deleted"); return go("/patching", f"Patch group '{g['name']}' deleted")


def queue(aid, kind, who, group_id=None, change_id=None, reboot_policy=None):
    if kind not in JOB_KINDS: raise HTTPException(400, "unknown job type")
    dup = q("SELECT id FROM patch_jobs WHERE asset_id=? AND kind=? AND status IN ('Queued','Sent')", (aid, kind), one=True)
    if dup: return dup["id"]
    return ex("INSERT INTO patch_jobs(asset_id, group_id, kind, status, reboot_policy, requested_by, created, change_id) VALUES(?,?,?,?,?,?,?,?)",
              (aid, group_id, kind, "Queued", reboot_policy or "manual", who, now(), change_id))


def _targets(u, asset_id, group_id):
    if group_id:
        g = _group(u, group_id, write=True); scope = g["os_scope"]
        rows = [r for r in servers(group_id) if scope == "all" or r["os_family"] == scope]
        return [r["id"] for r in rows], g
    return [_asset_for_write(u, asset_id)["id"]], None


@router.post("/patching/queue")
def queue_job(u=Depends(user), kind: str = Form(...), asset_id: int = Form(0), group_id: int = Form(0), confirm: str = Form("")):
    require(u, "Server")
    if kind not in PATCH_PAGE_KINDS: raise HTTPException(400, "unknown job type")
    if kind == "patch_apply" and confirm.strip().upper() != "PATCH": return go("/patching", "Type PATCH to confirm a patch run (it installs updates on the server)")
    ids, g = _targets(u, asset_id, group_id)
    jids = [queue(a, kind, u["username"], group_id or None, reboot_policy=(g or {}).get("reboot_policy")) for a in ids]
    audit(u, f"patching: queued {kind} for {len(ids)} server(s) (jobs {', '.join(map(str, jids))})")
    return go("/patching", f"{JOB_KINDS[kind]} queued for {len(ids)} server(s); the agent picks it up on its next check-in (about a minute)")


def change_text(names, rows, kind="patch_apply", g=None):
    L = [f"Server patching from MMIT ({'group ' + g['name'] if g else 'single server'}). Network devices are planned separately in MMIT Network patching.", ""]
    if g: L.append(f"Maintenance window: {g['maint_day']} {g['maint_time']} · reboot policy: {REBOOT.get(g['reboot_policy'], g['reboot_policy'])}")
    for r in rows:
        st = q("SELECT pending_json FROM asset_patch_status WHERE asset_id=?", (r["id"],), one=True)
        pend = json.loads(st["pending_json"] or "[]") if st else []
        L.append(f"- {r['name']}: {len(pend)} pending ({sum(1 for p in pend if p['security'])} security){' · reboot required' if r.get('reboot_required') else ''}")
        for p in pend[:40]: L.append(f"    {p['name']} {p.get('current') or ''} -> {p.get('available') or ''}{' [security]' if p['security'] else ''}")
    L += ["", "Plan: 1) Dry-run / preview in MMIT Server patching. 2) Queue patch run after approval. 3) Review the captured output in patch history.",
          "Verification: MMIT shows 0 pending security updates for each server after the post-patch inventory refresh; services and monitoring normal."]
    return "\n".join(L)


@router.post("/patching/change")
def patch_change(u=Depends(user), asset_id: int = Form(0), group_id: int = Form(0)):
    require(u, "Server")
    ids, g = _targets(u, asset_id, group_id)
    rows = [r for r in servers() if r["id"] in ids]
    if not rows: return go("/patching", "No servers to include")
    from ..main import _add_approvals
    oid = g["org_id"] if g else q("SELECT org_id FROM assets WHERE id=?", (ids[0],), one=True)["org_id"]
    title = f"Server patching: {g['name'] if g else rows[0]['name']}"
    cid = ex("INSERT INTO changes(title,description,change_type,risk,requester,status,backout,org_id) VALUES(?,?,?,?,?,?,?,?)",
             (title, change_text([r["name"] for r in rows], rows, g=g), "Normal", "Medium", u["username"], "Draft",
              "Restore the pre-patch VM snapshot / backup, or roll back the packages (apt: install the previous version; dnf history undo; Windows: uninstall the KB).", oid))
    for r in rows: ex("INSERT OR IGNORE INTO change_items(change_id,kind,ref_id,label) VALUES(?,?,?,?)", (cid, "asset", r["id"], r["name"]))
    _add_approvals(cid, "Server")
    audit(u, f"patching: change #{cid} drafted for {len(rows)} server(s)")
    return go(f"/changes/{cid}", f"Change #{cid} drafted for {len(rows)} server(s)")


@router.get("/patching/jobs/{jid}", response_class=HTMLResponse)
def job_detail(request: Request, jid: int, u=Depends(user)):
    require(u, *VIEW)
    j = q("SELECT j.*, a.name aname FROM patch_jobs j JOIN assets a ON a.id=j.asset_id WHERE j.id=?", (jid,), one=True)
    ten.object_or_404(j)
    return render(request, "patching_job.html", u, j=j, kinds=JOB_KINDS)


@router.get("/patching/compliance.csv")
def compliance_csv(request: Request, group: int = 0, u=Depends(user)):
    require(u, *VIEW)
    rows = servers(group)
    b = io.StringIO(); w = csv.writer(b)
    w.writerow(["Server", "IP", "OS family", "OS", "Patch groups", "Pending security", "Pending regular", "Reboot required", "Last checked", "Last patched", "Compliant", "Agent version"])
    for r in rows:
        w.writerow([r["name"], r["ip"] or "", r["os_family"], r.get("os_name") or r.get("os_version") or "", "; ".join(g["name"] for g in r["groups"]),
                    r.get("pending_security") or 0, r["pending_regular"], "yes" if r.get("reboot_required") else "no", r.get("last_checked") or "",
                    r.get("last_patched") or "", {True: "yes", False: "no", None: "not checked"}[r["compliant"]], r.get("agent_version") or ""])
    audit(u, f"patch compliance CSV export ({len(rows)} servers)")
    return Response(b.getvalue(), media_type="text/csv; charset=utf-8", headers={"Content-Disposition": "attachment; filename=patch-compliance.csv", "Cache-Control": "no-store"})


# ---------------------------------------------------------------- opt-in group schedule (OFF by default; never catches up)
def due(g, t=None):
    t = t or dt.datetime.now()
    if not int(g.get("auto_enabled") or 0) or WEEKDAY.get(g.get("maint_day")) != t.weekday(): return False
    try: hh, mm = [int(x) for x in (g.get("maint_time") or "02:00").split(":")[:2]]
    except ValueError: return False
    start = t.replace(hour=hh, minute=mm, second=0, microsecond=0)
    return start <= t < start + dt.timedelta(minutes=30) and (g.get("last_auto_run") or "")[:10] != t.date().isoformat()


def tick():
    for g in q("SELECT * FROM patch_groups WHERE auto_enabled=1"):
        if not due(g): continue
        ex("UPDATE patch_groups SET last_auto_run=? WHERE id=?", (now(), g["id"]))
        scope = g["os_scope"]
        for r in servers(g["id"]):
            if scope == "all" or r["os_family"] == scope: queue(r["id"], "patch_apply", "schedule", g["id"], reboot_policy=g["reboot_policy"])
        audit(None, f"patching: scheduled patch run queued for group #{g['id']} '{g['name']}'")
