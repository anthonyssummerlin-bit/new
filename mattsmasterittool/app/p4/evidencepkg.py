"""Signed audit evidence package: one zip per customer, optional RMF system and period.

Contents (only what the requester may see; queries go through the tenant scope):
  rmf/        OSCAL 1.2.3 SSP, POA&M, assessment results (with schema check result) + eMASS workbooks (when a system is picked)
  stig/       CKLB per device and checklist; attestations.csv (signer, expiry)
  inventory/  devices.csv (no credentials), eos-edge.csv (BOD 26-02)
  change/     changes.csv, approvals-ledger.json (e-signs for these changes/attestations), verify.json, drift.csv, config-hashes.csv
              (version hashes only; no config text)
  vuln/       findings.csv (BOD 26-04 inputs and due dates)
  network/    network_patching_compliance.csv, network_upgrade_plans.csv (network-device firmware compliance and upgrade plans)
  audit/      audit-log.csv for the period + audit-verify.json
  manifest.json  every file with SHA-256 and size, generator (version, commit), scope, requester, created_utc
  manifest.sig   Ed25519 signature (base64) over manifest.json with the e-sign key (/approvals/pubkey.pem)
Building and every download go into the hash-chained audit log. /evidence-package/verify re-checks a returned zip."""
from __future__ import annotations
import base64, csv, datetime as dt, hashlib, io, json, os, re, zipfile
from fastapi import APIRouter, Request, Form, Depends, HTTPException, UploadFile, File
from fastapi.responses import HTMLResponse, FileResponse
from ..db import q, ex, now, conn, DATA_DIR
from ..main import user, require, render, audit
from ..main_p2 import go
from . import tenancy as ten

router = APIRouter()
ROLES = ("ISSO", "Auditor")
PDIR = os.path.join(DATA_DIR, "evidence-packages")
SCHEMA = """
CREATE TABLE IF NOT EXISTS evidence_packages(id INTEGER PRIMARY KEY, org_id INTEGER, system_id INTEGER, period_from TEXT, period_to TEXT,
  requester TEXT, ts TEXT, fname TEXT, sha256 TEXT, manifest_sha256 TEXT, size INTEGER, files INTEGER, note TEXT);
"""

def migrate():
    with conn() as c: c.executescript(SCHEMA)
    ten._tables.clear()

def tick(): pass

def _csv(rows, cols):
    b = io.StringIO(); w = csv.writer(b); w.writerow(cols)
    for r in rows: w.writerow([r.get(c) if isinstance(r, dict) else r[i] for i, c in enumerate(cols)])
    return b.getvalue().encode()

def _j(o): return json.dumps(o, indent=1, default=str).encode()

def _slug(s): return re.sub(r"[^A-Za-z0-9_-]+", "_", s or "")[:40] or "x"

def sign(data: bytes) -> str:
    from . import approvals
    return base64.b64encode(approvals._key().sign(data)).decode()

def check_sig(data: bytes, sig_b64: str) -> bool:
    from . import approvals
    try: approvals._key().public_key().verify(base64.b64decode(sig_b64), data); return True
    except Exception: return False

def build(u, org_id, system_id=None, since="", until=""):
    """Return (zip bytes, manifest dict). Raises HTTPException on scope problems."""
    from . import approvals, auditlog, bod2602, bod2604, grc
    from .. import content, meta
    org = q("SELECT id, name FROM orgs WHERE id=?", (org_id,), one=True)
    if not org: raise HTTPException(404, "Customer not found")
    if not u.get("is_platform_admin"): ten.require_org_access(u, org_id, write=False)
    files = {}
    s = None
    if system_id:
        s = q("SELECT * FROM grc_systems WHERE id=?", (system_id,), one=True)
        if not s: raise HTTPException(404, "System not found")
        if s.get("org_id") not in (None, org_id): raise HTTPException(400, "That system belongs to another customer")
        oscal = {}
        for name, fn in (("ssp", grc.oscal_ssp), ("poam", grc.oscal_poam), ("ar", grc.oscal_ar)):
            doc = fn(system_id); errs = grc.validate_oscal(doc); oscal[name] = {"valid": not errs, "errors": errs[:20]}
            files[f"rmf/{name}.oscal.json"] = _j(doc)
        files["rmf/oscal-check.json"] = _j({"oscal-version": grc.OSCAL_VERSION, "catalog": grc.catalog_label(), "models": oscal})
        files["rmf/emass/control-information.xlsx"] = grc.emass_controls(system_id)
        files["rmf/emass/poam.xlsx"] = grc.emass_poam(system_id)
    assets = q("""SELECT id, name, type, vendor, model, os_version, serial, ip, site, status, criticality, public_exposed, edge_device,
                  hw_eol_date, os_eol_date, is_virtual, last_seen FROM assets WHERE org_id=? AND COALESCE(demo,0)=0 ORDER BY name""", (org_id,))
    aids = {a["id"] for a in assets}
    files["inventory/devices.csv"] = _csv(assets, ["id", "name", "type", "vendor", "model", "os_version", "serial", "ip", "site", "status", "criticality",
                                                   "public_exposed", "edge_device", "hw_eol_date", "os_eol_date", "is_virtual", "last_seen"])
    edge = [r for r in bod2602.rows() if r["id"] in aids]
    files["inventory/eos-edge.csv"] = _csv([dict(r, plan_status=r["plan"].get("status") or "", plan_date=r["plan"].get("plan_date") or "") for r in edge],
                                           ["id", "name", "vendor", "model", "os_version", "edge_why", "on_list", "eos", "state", "deadline", "rule", "plan_status", "plan_date"])
    # checklists
    for a in assets:
        for f in q("SELECT f.id, f.name, f.kind FROM asset_frameworks x JOIN frameworks f ON f.id=x.framework_id WHERE x.asset_id=? AND f.kind IN ('stig','cis')", (a["id"],)):
            try: files[f"stig/{_slug(a['name'])}/{_slug(f['name'])}.cklb"] = content.export_cklb(a["id"], f["id"]).encode()
            except Exception as e: files[f"stig/{_slug(a['name'])}/{_slug(f['name'])}.error.txt"] = str(e)[:300].encode()
    att = [dict(r) for r in q("SELECT * FROM cis_attest WHERE asset_id IN (SELECT id FROM assets WHERE org_id=?) ORDER BY id", (org_id,))]
    files["stig/attestations.csv"] = _csv(att, ["id", "asset_id", "ctrl_id", "framework_key", "status", "state", "proposed_by", "proposed_ts",
                                               "decided_by", "decided_ts", "expires", "evidence_sha", "esign_id", "reason"])
    # change + config
    per = lambda col: (f" AND {col} >= ?" if since else "") + (f" AND {col} <= ?" if until else "")
    pargs = [x for x in (since, (until + " 23:59:59") if until else "") if x]
    ch = q("SELECT id, title, change_type, risk, requester, start, end, status, ticket_id FROM changes WHERE org_id=? AND COALESCE(demo,0)=0" + per("start") + " ORDER BY id", (org_id, *pargs))
    files["change/changes.csv"] = _csv(ch, ["id", "title", "change_type", "risk", "requester", "start", "end", "status", "ticket_id"])
    refs = {("change", str(c["id"])) for c in ch} | {("cisattest", str(a["id"])) for a in att}
    led = [dict(r) for r in q("SELECT * FROM esign ORDER BY id") if (r["kind"], str(r["ref"])) in refs]
    files["change/approvals-ledger.json"] = _j({"public_key_pem": approvals.pubkey_pem().decode(), "records": led})
    v = approvals.verify(); files["change/verify.json"] = _j({"ledger_ok": v["ok"], "records_in_ledger": v["records"], "head": v["head"], "problems": v["problems"][:20]})
    dr = q("SELECT d.id, d.asset_id, d.version_id, d.baseline_id, d.ts, d.added, d.removed, d.status, d.change_id, d.expected, d.who, d.resolved_ts, d.note FROM cfg_drift d WHERE d.asset_id IN (SELECT id FROM assets WHERE org_id=?)" + per("d.ts") + " ORDER BY d.id", (org_id, *pargs))
    files["change/drift.csv"] = _csv(dr, ["id", "asset_id", "version_id", "baseline_id", "ts", "added", "removed", "status", "change_id", "expected", "who", "resolved_ts", "note"])
    cv = q("SELECT id, asset_id, ts, sha, size, source, who, baseline, change_id FROM cfg_versions WHERE asset_id IN (SELECT id FROM assets WHERE org_id=?)" + per("ts") + " ORDER BY id", (org_id, *pargs))
    files["change/config-hashes.csv"] = _csv(cv, ["id", "asset_id", "ts", "sha", "size", "source", "who", "baseline", "change_id"])
    # network-device firmware / patching (org-scoped; versions, statuses and plan state only, never credentials)
    try:
        from . import netpatch
        npx = netpatch.org_snapshot(org_id)
    except Exception:
        npx = {"devices": [], "plans": []}
    files["network/network_patching_compliance.csv"] = _csv(npx["devices"], ["device", "vendor", "model", "current_version", "target_baseline", "status", "managing_panorama"])
    files["network/network_upgrade_plans.csv"] = _csv(npx["plans"],
                                                    ["plan_id", "device", "vendor", "current_version", "target_version", "status", "guardrail_status",
                                                     "linked_change", "created", "completed"])
    # vulns
    vr = bod2604.rows_for(u, org_id=org_id)
    files["vuln/findings.csv"] = _csv(vr, ["asset_id", "aname", "cve_id", "status", "public_exposed", "kev", "kev_added", "automatable", "tech_impact",
                                          "ssvc_src", "first_seen", "bod_due", "bod_rule", "overdue", "cvss"])
    # audit
    ar = [dict(r) for r in auditlog._rows(u, since=since, until=until, limit=50000)]
    files["audit/audit-log.csv"] = _csv(ar, ["id", "ts", "who", "action", "prev_hash", "hash"])
    av = auditlog.verify(); files["audit/audit-verify.json"] = _j({k: av.get(k) for k in ("ok", "rows_checked", "pending", "first_bad_row", "missing_id", "anchors_ok", "anchors_bad")})
    b = meta.build_info()
    man = {"package": "MMIT audit evidence package", "format": 1,
           "generator": {"app": b.get("app_name"), "version": b.get("version"), "commit": b.get("git_commit")},
           "scope": {"customer_id": org_id, "customer": org["name"], "system_id": system_id, "system": (s or {}).get("name"), "from": since or None, "to": until or None},
           "requester": u["username"], "created_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
           "signature": {"alg": "Ed25519", "file": "manifest.sig", "public_key": "/approvals/pubkey.pem"},
           "files": [{"path": p, "sha256": hashlib.sha256(d).hexdigest(), "size": len(d)} for p, d in sorted(files.items())]}
    mbytes = json.dumps(man, indent=1).encode()
    zb = io.BytesIO()
    with zipfile.ZipFile(zb, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("manifest.json", mbytes); z.writestr("manifest.sig", sign(mbytes))
        z.writestr("README.txt", "MMIT audit evidence package.\nCheck: manifest.sig is an Ed25519 signature (base64) over manifest.json; the public key is at /approvals/pubkey.pem.\n"
                                 "Each file's SHA-256 is listed in manifest.json. Or upload the zip to /evidence-package/verify.\n"
                                 "Contents by folder: audit/, change/, inventory/, network/, rmf/ (when a system is picked), stig/, vuln/.\n"
                                 "network/network_patching_compliance.csv: network-device firmware compliance (device, vendor, model, current version, target baseline, status, managing Panorama).\n"
                                 "network/network_upgrade_plans.csv: network-device upgrade plans (plan ID, device, vendor, current/target version, status, guardrail status, linked change, created/completed).\n")
        for p, d in sorted(files.items()): z.writestr(p, d)
    return zb.getvalue(), man, hashlib.sha256(mbytes).hexdigest()

def verify_zip(data: bytes) -> dict:
    out = {"ok": False, "signature_ok": False, "files_checked": 0, "problems": []}
    try: z = zipfile.ZipFile(io.BytesIO(data))
    except Exception: out["problems"].append("not a zip file"); return out
    names = set(z.namelist())
    if "manifest.json" not in names or "manifest.sig" not in names: out["problems"].append("manifest.json or manifest.sig missing"); return out
    mb = z.read("manifest.json"); out["signature_ok"] = check_sig(mb, z.read("manifest.sig").decode().strip())
    if not out["signature_ok"]: out["problems"].append("manifest signature does not match this server's key")
    man = json.loads(mb); listed = set()
    for f in man.get("files", []):
        listed.add(f["path"])
        if f["path"] not in names: out["problems"].append(f"missing: {f['path']}"); continue
        if hashlib.sha256(z.read(f["path"])).hexdigest() != f["sha256"]: out["problems"].append(f"changed: {f['path']}")
        out["files_checked"] += 1
    extra = names - listed - {"manifest.json", "manifest.sig", "README.txt"}
    out["problems"] += [f"not in manifest: {n}" for n in sorted(extra)]
    out["scope"] = man.get("scope"); out["created_utc"] = man.get("created_utc"); out["requester"] = man.get("requester")
    out["manifest_sha256"] = hashlib.sha256(mb).hexdigest()
    out["ok"] = out["signature_ok"] and not out["problems"]
    return out

def _orgs(u):
    if u.get("is_platform_admin"): return q("SELECT id, name FROM orgs ORDER BY name")
    sc = ten.scope_for_user(u["username"]); ids = sorted((sc.get("allowed") or set()) if isinstance(sc, dict) else set())
    return [o for o in q("SELECT id, name FROM orgs ORDER BY name") if o["id"] in ids]

@router.get("/evidence-package", response_class=HTMLResponse)
def page(request: Request, msg: str = "", u=Depends(user)):
    require(u, *ROLES)
    orgs = _orgs(u); oids = {o["id"] for o in orgs}
    systems = [s for s in q("SELECT id, name, org_id FROM grc_systems WHERE kind='system' ORDER BY name") if s.get("org_id") is None or s["org_id"] in oids]
    pk = [p for p in q("SELECT * FROM evidence_packages ORDER BY id DESC LIMIT 100") if p["org_id"] in oids]
    return render(request, "evidence_pkg.html", u, orgs=orgs, systems=systems, pk=pk, msg=msg)

@router.post("/evidence-package/build")
def r_build(org_id: int = Form(...), system_id: str = Form(""), since: str = Form(""), until: str = Form(""), u=Depends(user)):
    require(u, *ROLES)
    for d in (since, until):
        if d and not re.match(r"^\d{4}-\d{2}-\d{2}$", d): raise HTTPException(400, "Dates must be YYYY-MM-DD")
    sid = int(system_id) if system_id.isdigit() else None
    data, man, msha = build(u, org_id, sid, since, until)
    os.makedirs(PDIR, exist_ok=True)
    zsha = hashlib.sha256(data).hexdigest()
    org = q("SELECT name FROM orgs WHERE id=?", (org_id,), one=True)
    fname = f"audit-package_{_slug(org['name'])}_{sid or 'all'}_{since or 'start'}_{until or dt.date.today().isoformat()}_{zsha[:8]}.zip"
    with open(os.path.join(PDIR, fname), "wb") as f: f.write(data)
    pid = ex("""INSERT INTO evidence_packages(org_id,system_id,period_from,period_to,requester,ts,fname,sha256,manifest_sha256,size,files)
                VALUES(?,?,?,?,?,?,?,?,?,?,?)""", (org_id, sid, since or None, until or None, u["username"], now(), fname, zsha, msha, len(data), len(man["files"])))
    audit(u, f"evidence package #{pid} built for customer {org_id} system {sid or '-'} {since or 'start'}..{until or 'today'}: {len(man['files'])} files, zip sha256 {zsha}")
    return go("/evidence-package", f"Package #{pid} ready. Zip SHA-256 {zsha}")

@router.get("/evidence-package/{pid:int}/download")
def r_dl(pid: int, u=Depends(user)):
    require(u, *ROLES)
    p = q("SELECT * FROM evidence_packages WHERE id=?", (pid,), one=True)
    if not p: raise HTTPException(404)
    if not u.get("is_platform_admin"): ten.require_org_access(u, p["org_id"], write=False)
    path = os.path.join(PDIR, p["fname"])
    if not os.path.realpath(path).startswith(os.path.realpath(PDIR) + os.sep) or not os.path.exists(path): raise HTTPException(404, "Package file is gone")
    if hashlib.sha256(open(path, "rb").read()).hexdigest() != p["sha256"]: raise HTTPException(409, "The stored package changed since it was built")
    audit(u, f"evidence package #{pid} downloaded (sha256 {p['sha256']})")
    return FileResponse(path, filename=p["fname"], media_type="application/zip", headers={"X-Package-SHA256": p["sha256"]})

@router.post("/evidence-package/verify", response_class=HTMLResponse)
async def r_verify(request: Request, file: UploadFile = File(...), u=Depends(user)):
    require(u, *ROLES)
    from .. import security as sec
    data = await sec.read_upload_limited(file)
    res = verify_zip(data); res["zip_sha256"] = hashlib.sha256(data).hexdigest()
    known = q("SELECT id FROM evidence_packages WHERE sha256=?", (res["zip_sha256"],), one=True)
    res["known_package"] = known["id"] if known else None
    audit(u, f"evidence package verify: ok={res['ok']} sig={res['signature_ok']} files={res['files_checked']} problems={len(res['problems'])}")
    if "json" in (request.headers.get("accept") or ""):
        from fastapi.responses import JSONResponse; return JSONResponse(res)
    return render(request, "evidence_pkg_verify.html", u, r=res)
