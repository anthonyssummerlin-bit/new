"""Per-customer (tenant) on-demand report: HTML (printable) + XLSX. No email / no schedules."""
from __future__ import annotations
import csv, io, datetime as dt
from fastapi import APIRouter, Request, Form, Depends, HTTPException
from fastapi.responses import HTMLResponse, StreamingResponse
from ..db import q, now
from ..main import user, require, render, audit
from ..main_p2 import go

router = APIRouter()
ROLES = ("Network", "ISSO", "Server", "PM", "Finance", "Admin")

def _plat_or_tenant_admin(u):
    if u.get("is_platform_admin"): return True
    from . import tenancy as ten
    if ten.admin_orgs(u):
        return True
    raise HTTPException(403, "Global administrator or tenant admin only")

def _orgs_for(u):
    from . import tenancy as ten
    if u.get("is_platform_admin"):
        return ten.q_raw("SELECT id, name FROM orgs ORDER BY name")
    adm = ten.admin_orgs(u)
    return [o for o in ten.q_raw("SELECT id, name FROM orgs ORDER BY name") if o["id"] in adm]

def _require_org(u, org_id: int):
    from . import tenancy as ten
    if u.get("is_platform_admin"):
        o = ten.q_raw("SELECT * FROM orgs WHERE id=?", (org_id,))
        if not o: raise HTTPException(404, "Customer not found")
        return o[0]
    # Tenant admin of this org (or ancestor subtree covered by admin_orgs)
    if int(org_id) not in ten.admin_orgs(u):
        raise HTTPException(403, "Tenant admin of this customer required")
    o = q("SELECT * FROM orgs WHERE id=?", (org_id,), one=True)
    if not o: raise HTTPException(404, "Customer not found")
    return o

def _parse_range(date_from: str, date_to: str):
    today = dt.date.today()
    try: fr = dt.date.fromisoformat(date_from) if date_from else today - dt.timedelta(days=30)
    except Exception: fr = today - dt.timedelta(days=30)
    try: to = dt.date.fromisoformat(date_to) if date_to else today
    except Exception: to = today
    if to < fr: fr, to = to, fr
    return fr.isoformat(), to.isoformat()

def build_report(org_id: int, date_from: str, date_to: str):
    """Gather tenant-scoped sections. Uses q() so SCOPE_HOOK applies for tenant sessions;
    platform admin must filter by org_id explicitly."""
    from . import tenancy as ten
    # Platform admin is unscoped — always filter by org_id.
    assets = ten.q_raw(
        "SELECT id,name,type,vendor,model,ip,site,status,last_seen,eol_date,hw_eol_date,os_eol_date,hw_eol_tier,os_eol_tier,is_virtual,owner_group FROM assets WHERE org_id=? AND COALESCE(demo,0)=0 ORDER BY name",
        (org_id,))
    aids = [a["id"] for a in assets]
    aid_sql = ",".join("?" * len(aids)) if aids else "NULL"

    def by_assets(sql, extra=()):
        if not aids: return []
        return ten.q_raw(sql.format(aids=aid_sql), tuple(aids) + tuple(extra))

    # Device health
    health = {"up": 0, "down": 0, "unknown": 0, "other": 0}
    for a in assets:
        st = (a.get("status") or "unknown").lower()
        if st in health: health[st] += 1
        else: health["other"] += 1

    # Findings in range (first_seen / fixed_ts)
    findings_open = by_assets(
        "SELECT id,title,severity,status,kind,first_seen,fixed_ts,asset_id FROM findings WHERE asset_id IN ({aids}) AND status NOT IN ('Closed','Fixed','Accepted Risk') ORDER BY severity DESC, id DESC LIMIT 200")
    findings_closed = by_assets(
        "SELECT id,title,severity,status,kind,first_seen,fixed_ts,asset_id FROM findings WHERE asset_id IN ({aids}) AND status IN ('Closed','Fixed','Accepted Risk') AND COALESCE(fixed_ts,first_seen) BETWEEN ? AND ? ORDER BY id DESC LIMIT 200",
        (date_from, date_to + " 23:59:59"))

    # Compliance posture: open vs closed counts
    all_f = by_assets("SELECT status, COUNT(*) n FROM findings WHERE asset_id IN ({aids}) GROUP BY status")
    compliance = {r["status"] or "(blank)": r["n"] for r in all_f}

    # POA&M (tenant plans)
    poam_plans = ten.q_raw("SELECT id,system_name,org_display,date_this FROM poam_plans WHERE org_id=? ORDER BY id DESC LIMIT 50", (org_id,))
    poam_items = ten.q_raw(
        """SELECT i.id,i.weakness AS title,i.status,i.risk_level AS severity,i.scheduled_completion AS due,
                  p.system_name AS plan
           FROM poam_items i JOIN poam_plans p ON p.id=i.plan_id
           WHERE p.org_id=? ORDER BY i.id DESC LIMIT 200""", (org_id,))

    # EOL risk
    today = dt.date.today()
    eol_rows = []
    for a in assets:
        life = ten.q_raw("SELECT field,date FROM asset_lifecycle WHERE asset_id=? AND date IS NOT NULL AND date!=''", (a["id"],))
        dates = {r["field"]: r["date"] for r in life}
        if a.get("eol_date") and "eol" not in dates: dates["eol"] = a["eol_date"]
        if not dates: continue
        status = "supported"
        for f in ("eol", "eosupport"):
            d = dates.get(f)
            if d:
                try:
                    if dt.date.fromisoformat(d[:10]) < today: status = "past_eol"; break
                except Exception: pass
        if status != "past_eol":
            for f in ("eosale", "eosupport", "eol"):
                d = dates.get(f)
                if not d: continue
                try:
                    if dt.date.fromisoformat(d[:10]) <= today + dt.timedelta(days=180):
                        status = "nearing"; break
                except Exception: pass
        eol_rows.append({**a, "life_status": status, "eol": dates.get("eol") or a.get("eol_date") or "",
                         "eosale": dates.get("eosale") or "", "eosupport": dates.get("eosupport") or ""})

    # Expiring certs (60d)
    certs = ten.q_raw(
        """SELECT id,name,host,port,not_after,status,org_id FROM certs
           WHERE org_id=? AND not_after IS NOT NULL AND not_after!=''
           AND date(not_after) <= date('now','+60 days') ORDER BY not_after LIMIT 200""", (org_id,))

    # Config backup status
    cfg = []
    for a in assets:
        latest = ten.q_raw("SELECT ts,source,baseline FROM cfg_versions WHERE asset_id=? ORDER BY id DESC LIMIT 1", (a["id"],))
        cfg.append({"id": a["id"], "name": a["name"], "ip": a.get("ip"),
                    "last_backup": (latest[0]["ts"] if latest else None),
                    "source": (latest[0].get("source") if latest else None),
                    "has_baseline": bool(latest and latest[0].get("baseline"))})

    # Tickets / changes in range (org-scoped tables)
    tickets = ten.q_raw(
        """SELECT t.id,t.title,t.status,t.priority,t.group_name,t.created,t.closed,cc.code AS charge_code
           FROM tickets t LEFT JOIN charge_codes cc ON cc.id=t.charge_code_id
           WHERE t.org_id=? AND substr(t.created,1,10) BETWEEN ? AND ? ORDER BY t.id DESC LIMIT 300""",
        (org_id, date_from, date_to))
    from .custdir import report_sections
    extra = report_sections(org_id)
    changes = ten.q_raw(
        """SELECT id,title,status,risk,start,end FROM changes
           WHERE org_id=? AND substr(COALESCE(start,end,''),1,10) BETWEEN ? AND ? ORDER BY id DESC LIMIT 300""",
        (org_id, date_from, date_to))

    try:
        from . import netpatch
        netpatching = netpatch.org_snapshot(org_id)
    except Exception:
        netpatching = None

    return {
        "netpatching": netpatching,
        "assets": assets, "health": health,
        "findings_open": findings_open, "findings_closed": findings_closed, "compliance": compliance,
        "poam_plans": poam_plans, "poam_items": poam_items,
        "eol_rows": eol_rows, "certs": certs, "cfg": cfg,
        "tickets": tickets, "changes": changes,
        "contacts": extra["contacts"], "charge_codes": extra["charge_codes"],
        "date_from": date_from, "date_to": date_to,
        "generated": now(),
    }

@router.get("/reports/customer", response_class=HTMLResponse)
def customer_report_form(request: Request, u=Depends(user), msg: str = "", org: int = 0,
                         date_from: str = "", date_to: str = ""):
    _plat_or_tenant_admin(u)
    require(u, *ROLES)
    orgs = _orgs_for(u)
    today = dt.date.today()
    fr = date_from or (today - dt.timedelta(days=30)).isoformat()
    to = date_to or today.isoformat()
    data = None; org_row = None
    if org:
        org_row = _require_org(u, org)
        fr, to = _parse_range(fr, to)
        data = build_report(org, fr, to)
    return render(request, "customer_report.html", u, orgs=orgs, org=org, org_row=org_row,
                  date_from=fr, date_to=to, data=data, msg=msg)

@router.post("/reports/customer")
def customer_report_run(u=Depends(user), org_id: str = Form(...), date_from: str = Form(""), date_to: str = Form("")):
    _plat_or_tenant_admin(u)
    require(u, *ROLES)
    if not org_id.isdigit(): return go("/reports/customer", "Pick a customer")
    oid = int(org_id); _require_org(u, oid)
    fr, to = _parse_range(date_from, date_to)
    audit(u, f"customer report org={oid} {fr}..{to}")
    return go(f"/reports/customer?org={oid}&date_from={fr}&date_to={to}", "Report ready — print or download XLSX")

@router.get("/reports/customer.xlsx")
def customer_report_xlsx(u=Depends(user), org: int = 0, date_from: str = "", date_to: str = ""):
    _plat_or_tenant_admin(u)
    require(u, *ROLES)
    if not org: raise HTTPException(400, "org required")
    org_row = _require_org(u, org)
    fr, to = _parse_range(date_from, date_to)
    data = build_report(org, fr, to)
    from openpyxl import Workbook
    from openpyxl.styles import Font
    wb = Workbook(); wb.remove(wb.active)

    def sheet(title, headers, rows):
        ws = wb.create_sheet(title[:31]); ws.append(headers)
        for c in ws[1]: c.font = Font(bold=True)
        for r in rows: ws.append(list(r))
        return ws

    sheet("Summary", ["Metric", "Value"], [
        ("Customer", org_row["name"]), ("Org ID", org), ("From", fr), ("To", to), ("Generated", data["generated"]),
        ("Assets", len(data["assets"])), ("Up", data["health"]["up"]), ("Down", data["health"]["down"]),
        ("Open findings", len(data["findings_open"])), ("Closed in range", len(data["findings_closed"])),
        ("EOL nearing/past", sum(1 for r in data["eol_rows"] if r["life_status"] != "supported")),
        ("Certs ≤60d", len(data["certs"])), ("Tickets in range", len(data["tickets"])), ("Changes in range", len(data["changes"])),
    ])
    sheet("Assets", ["id","name","type","vendor","model","ip","site","status","last_seen","hw_eol_date","os_eol_date","overall_eol"],
          [(a["id"],a["name"],a.get("type"),a.get("vendor"),a.get("model"),a.get("ip"),a.get("site"),a.get("status"),a.get("last_seen"), ("N/A (virtual)" if a.get("is_virtual") else a.get("hw_eol_date")), a.get("os_eol_date"), a.get("eol_date")) for a in data["assets"]])
    sheet("Findings open", ["id","title","severity","status","kind","first_seen","asset_id"],
          [(f["id"],f["title"],f.get("severity"),f.get("status"),f.get("kind"),f.get("first_seen"),f.get("asset_id")) for f in data["findings_open"]])
    sheet("Findings closed", ["id","title","severity","status","fixed_ts","asset_id"],
          [(f["id"],f["title"],f.get("severity"),f.get("status"),f.get("fixed_ts"),f.get("asset_id")) for f in data["findings_closed"]])
    sheet("POA&M", ["id","title","status","severity","due","plan"],
          [(i["id"],i.get("title"),i.get("status"),i.get("severity"),i.get("due"),i.get("plan")) for i in data["poam_items"]])
    sheet("EOL", ["id","name","status","eosale","eosupport","eol"],
          [(r["id"],r["name"],r["life_status"],r.get("eosale"),r.get("eosupport"),r.get("eol")) for r in data["eol_rows"]])
    sheet("Certs", ["id","name","host","port","not_after","status"],
          [(c["id"],c.get("name"),c.get("host"),c.get("port"),c.get("not_after"),c.get("status")) for c in data["certs"]])
    sheet("Config backups", ["asset_id","name","ip","last_backup","source","has_baseline"],
          [(c["id"],c["name"],c.get("ip"),c.get("last_backup"),c.get("source"),c.get("has_baseline")) for c in data["cfg"]])
    npx = data.get("netpatching")
    if npx:
        ns = npx["summary"]
        sheet("Network firmware", ["Metric", "Value"], [
            ("Network devices", ns["devices"]), ("Firmware baselines", ns["baselines"]),
            *[(st, ns["by"].get(st, 0)) for st in netpatch_status_order()],
            ("Compliant % (devices with a baseline)", "n/a" if ns["pct"] is None else ns["pct"]),
            ("Upgrade plans", ns["plans_total"]), ("Active upgrade plans", ns["plans_active"]), ("Blocked upgrade plans", ns["plans_blocked"]),
            ("Panorama guardrail blocks", ns["guardrail_blocks"]),
        ])
        sheet("Network firmware vendors", ["Vendor", "Devices", *netpatch_status_order()],
              [(v["vendor"], v["devices"], *[v.get(st, 0) for st in netpatch_status_order()]) for v in npx["by_vendor"]])
        sheet("Network firmware devices", ["Device", "Vendor", "Model", "Current version", "Target baseline", "Status", "Managing Panorama"],
              [(d["device"], d["vendor"], d["model"], d["current_version"], d["target_baseline"], d["status"], d["managing_panorama"]) for d in npx["devices"]])
        sheet("Network upgrade plans", ["Plan", "Device", "Vendor", "Current version", "Target version", "Status", "Guardrail status", "Linked change", "Created", "Completed"],
              [(p["plan_id"], p["device"], p["vendor"], p["current_version"], p["target_version"], p["status"], p["guardrail_status"], p["linked_change"], p["created"], p["completed"]) for p in npx["plans"]])
    sheet("Tickets", ["id","title","status","priority","group","created","closed","charge_code"],
          [(t["id"],t.get("title"),t.get("status"),t.get("priority"),t.get("group_name"),t.get("created"),t.get("closed"),t.get("charge_code")) for t in data["tickets"]])
    sheet("Changes", ["id","title","status","risk","start","end"],
          [(c["id"],c.get("title"),c.get("status"),c.get("risk"),c.get("start"),c.get("end")) for c in data["changes"]])
    sheet("Contacts", ["id","name","title","email","phone","phone2","roles","notes","active"],
          [(c["id"],c.get("name"),c.get("title"),c.get("email"),c.get("phone"),c.get("phone2"),c.get("roles_label"),c.get("notes"),
            "active" if c.get("active") else "inactive") for c in data.get("contacts") or []])
    sheet("Charge codes", ["id","code","description","start","end","status","default"],
          [(c["id"],c.get("code"),c.get("description"),c.get("start_date"),c.get("end_date"),c.get("status"),
            "yes" if c.get("is_default") else "") for c in data.get("charge_codes") or []])

    buf = io.BytesIO(); wb.save(buf); buf.seek(0)
    audit(u, f"customer report xlsx org={org} {fr}..{to}")
    fn = f"mmit_customer_{org}_{fr}_{to}.xlsx"
    return StreamingResponse(buf, media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                             headers={"Content-Disposition": f"attachment; filename={fn}"})

def netpatch_status_order():
    from . import netpatch
    return netpatch.STATUS_ORDER


JINJA = {}
