"""Network-device patching (/netpatch): baselines, groups, compliance across vendors, Panorama-first guardrail, plan lifecycle with
pre/post-flight gating and runbooks, change drafting, CSV/JSON reports, CSRF + RBAC (viewer read-only, Network writes, tenant scope)."""
import os, sys, tempfile, re, json, csv, io
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, q, now
from app import nav
from app.p4 import netpatch as N
def ok(m): print("PASS", m)

# ---- pure helpers
assert N.extract_version("PAN-OS 11.1.4-h7") == "11.1.4-h7" and N.extract_version("FortiOS v7.4.3 build2573") == "7.4.3"
assert N.extract_version("Junos 22.4R3-S2") == "22.4R3-S2" and N.extract_version("") == "" and N.extract_version("unknown") == ""
assert N.ver_cmp("11.1.4-h7", "11.1.4") == 1 and N.ver_cmp("11.2.0", "11.1.10") == 1 and N.ver_cmp("10.2", "10.2.0") == 0
assert N.ver_cmp("17.9.4a", "17.9.4") == 1 and N.ver_cmp("7.16.2", "7.16.10") == -1 and N.ver_cmp("x", "1.0") is None
labels = [N.VENDORS[k][0] for k in N.VENDOR_ORDER]; assert labels == sorted(labels, key=str.lower) and len(labels) == 15
assert labels == ["Arista", "Aruba", "Check Point", "Cisco ASA", "Cisco FTD", "Cisco IOS-XE", "F5 BIG-IP", "FortiGate", "Juniper Junos", "MikroTik",
                  "Palo Alto PAN-OS", "Palo Alto Panorama", "pfSense", "Ubiquiti", "VyOS"]
det = {"Panorama": "panorama", "PA-440": "panos", "ASA 5516": "cisco_asa", "Firepower 2110": "cisco_ftd", "C8000V": "cisco_iosxe"}
for m, v in det.items(): assert N.detect_vendor({"vendor": "Cisco" if v.startswith("cisco") else "Palo Alto Networks", "model": m}) == v, m
assert not N.is_network({"vendor": "Dell", "model": "R740", "type": "Server"}) and N.is_network({"vendor": "Arista", "model": "7050", "type": "Switch"})
B = {"id": 1, "vendor": "fortigate", "model": "", "target_version": "7.4.5", "min_version": "7.2.0"}
assert N.compliance("7.4.5", B) == "Compliant" and N.compliance("7.4.6", B) == "Compliant" and N.compliance("7.4.3", B) == "Update Available"
assert N.compliance("7.0.12", B) == "Behind Baseline" and N.compliance("", B) == "Unknown Version" and N.compliance("7.4.3", None) == "No Baseline"
bl = [dict(B), {"id": 2, "vendor": "fortigate", "model": "61E", "target_version": "7.2.10", "min_version": ""}]
assert N.pick_baseline("fortigate", "FortiGate 61E", bl)["id"] == 2 and N.pick_baseline("fortigate", "FortiGate 100F", bl)["id"] == 1 and N.pick_baseline("vyos", "", bl) is None
for v in N.VENDORS:
    pre, post = N.checklist(v); assert {"backup", "change", "rollback"} <= {k for k, _ in pre} and {"version", "health", "backup"} <= {k for k, _ in post}, v
    assert v in N.VENDOR_STEPS
rb = N.runbook({"id": 7, "vendor": "panos", "current_version": "10.2.9", "target_version": "11.1.4", "status": "approved"}, {"name": "fw1"}, {"name": "pano1", "os_version": "11.1.6"})
assert "Pre-flight checks" in rb and "Post-flight checks" in rb and "passive peer first" in rb and "pano1" in rb and "does not push firmware" in rb
ok("pure: version parse/compare, 15 vendors alphabetical, detection, compliance states, model-specific baselines, checklists + runbooks")

# ---- every vendor runbook is operator-ready (pre-flight, upgrade, post-flight, rollback, limitations)
SECTIONS = ("Pre-flight checks:", "Upgrade steps:", "Post-flight checks:", "Rollback", "Rollback commands:", "Vendor limitations:")
for v in N.VENDOR_ORDER:
    rb = N.runbook({"id": 9, "vendor": v, "current_version": "1.0.0", "target_version": "2.0.0", "status": "approved"}, {"name": "dev-" + v})
    for sec in SECTIONS: assert sec in rb, (v, sec)
    assert len(rb) > 800, (v, len(rb))
    d = N.VENDOR_DETAIL[v]; assert d["rollback"] and d["limits"], v
    tail = rb.split("Rollback commands:", 1)[1]
    assert all(c in tail for c in d["rollback"]), v
    if v not in ("panos", "panorama"):
        assert d["pre"] and d["seq"] and d["post"], v
        assert "Pre-flight CLI / GUI (copy / paste):" in rb and "Upgrade sequence (vendor-specific):" in rb and "Post-flight verification CLI / GUI:" in rb, v
        assert all(c in rb for c in d["pre"] + d["seq"] + d["post"]), v
    else:
        assert "Pre-flight CLI (copy / paste):" in rb and "Post-flight CLI:" in rb and "PAN-OS execution path:" in rb, v
assert "install source flash:" in N.runbook({"vendor": "arista"}, {"name": "a"}) and "HD1.2" in N.runbook({"vendor": "f5"}, {"name": "f"})
assert "install add file bootflash:" in N.runbook({"vendor": "cisco_iosxe"}, {"name": "c"}) and "CPUSE" in N.runbook({"vendor": "checkpoint"}, {"name": "k"})
assert "routerboard upgrade" in N.runbook({"vendor": "mikrotik"}, {"name": "m"}) and "default-boot" in N.runbook({"vendor": "vyos"}, {"name": "v"})
assert "beadm activate" in N.runbook({"vendor": "pfsense"}, {"name": "p"}) and "FortiManager first" in N.runbook({"vendor": "fortigate"}, {"name": "g"})
assert "FMC" in N.runbook({"vendor": "cisco_ftd"}, {"name": "t"}) and "Simulated / runbook only" in N.runbook({"vendor": "ubiquiti"}, {"name": "u"})
assert [N.VENDORS[k][0] for k in N.VENDOR_ORDER if k in N.VENDOR_DETAIL] == labels
assert N.detail_section("") == "" and N.detail_section("unknown") == ""
ok("all 15 vendor runbooks (alphabetical) carry pre-flight CLI/GUI, vendor upgrade sequence, post-flight verification, rollback commands and limitations")

# ---- nav
M = nav.menu_for({"username": "x", "is_platform_admin": True, "group_list": ["Admin"]}, "/netpatch")
ops = next(s for s in M["sections"] if s["name"] == "Operate"); L = [l for _h, l in ops["links"]]
assert "Network patching" in L and all([l for _h, l in b["links"]] == sorted([l for _h, l in b["links"]], key=str.lower) for b in ops["subs"]) and L[:2] == ["Network patching", "Server patching"] and M["active"][0] == "/netpatch"
ok("sidebar: Network patching in Operations, alphabetical, active on /netpatch")

with TestClient(app, raise_server_exceptions=True) as c:
    ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", ("Org A", None, now())); A = q("SELECT id FROM orgs WHERE name='Org A'", one=True)["id"]
    ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", ("Org B", None, now())); Bo = q("SELECT id FROM orgs WHERE name='Org B'", one=True)["id"]
    for un, grp, pa in (("padm", "Admin,Network", 1), ("neteng", "Network", 0), ("viewer", "Auditor", 0)):
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", (un, hashpw("Pw-12345678!x"), un, un + "@x.invalid", grp, pa))
    for un in ("neteng", "viewer"): ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", (un, A, "operator"))

    def mk(name, vendor, model, ver, typ="Firewall", org=A):
        return ex("INSERT INTO assets(name,type,vendor,model,os_version,ip,org_id) VALUES(?,?,?,?,?,?,?)", (name, typ, vendor, model, ver, "198.51.100." + str(len(name)), org))
    PANO = mk("pano1", "Palo Alto Networks", "Panorama", "PAN-OS 11.1.4", "Management")
    FW = mk("fw-edge", "Palo Alto Networks", "PA-440", "PAN-OS 10.2.9-h1")
    FG = mk("fgt-branch", "Fortinet", "FortiGate 61E", "FortiOS v7.0.12 build0523")
    SW = mk("core-sw", "Arista", "7050SX", "EOS 4.31.2F", "Switch")
    VY = mk("edge-vyos", "VyOS", "VyOS", "", "Router")
    SRV = mk("app-srv", "Dell", "R740", "Rocky Linux 9.9", "Server")
    OTHER = mk("fw-otherorg", "Palo Alto Networks", "PA-440", "PAN-OS 10.1.0", org=Bo)

    def login(un):
        c.cookies.clear(); t = c.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', t)
        c.post("/login", data={"username": un, "password": "Pw-12345678!x", **({"csrf_token": m.group(1)} if m else {})})
    tok = lambda: (re.search(r'name="csrf-token" content="([^"]+)"', c.get("/netpatch").text) or [None, ""])[1]
    P = lambda path, data: c.post(path, data={**data, "csrf_token": tok()}, follow_redirects=False)

    login("padm")
    assert c.get("/netpatch").status_code == 200
    assert re.search(r'<link rel="icon" href="data:', c.get("/netpatch").text)   # inline icon: browsers must not request /favicon.ico (404 console error on every page)
    r = P("/netpatch/baselines/save", {"id": "0", "vendor": "panos", "target_version": "11.1.6", "min_version": "10.2.0", "advisory": "PAN-SA advisory notes", "org_id": str(A)})
    assert r.status_code == 303
    P("/netpatch/baselines/save", {"id": "0", "vendor": "fortigate", "target_version": "7.4.5", "min_version": "7.2.0", "org_id": str(A)})
    P("/netpatch/baselines/save", {"id": "0", "vendor": "arista", "target_version": "4.31.2F", "org_id": str(A)})
    P("/netpatch/baselines/save", {"id": "0", "vendor": "panorama", "target_version": "11.1.6", "org_id": str(A)})
    P("/netpatch/baselines/save", {"id": "0", "vendor": "vyos", "target_version": "1.4.1", "org_id": str(A)})
    assert len(q("SELECT * FROM network_patch_baselines")) == 5
    r = P("/netpatch/baselines/save", {"id": "0", "vendor": "vyos", "target_version": "1.4", "min_version": "1.5"}); assert "Minimum" in r.headers["location"] or "minimum" in r.headers["location"].lower()
    r = P("/netpatch/baselines/save", {"id": "0", "vendor": "nope", "target_version": "1.0"}); assert len(q("SELECT * FROM network_patch_baselines")) == 5
    bid = q("SELECT id FROM network_patch_baselines WHERE vendor='vyos'", one=True)["id"]
    P("/netpatch/baselines/save", {"id": str(bid), "vendor": "vyos", "target_version": "1.4.2"}); assert q("SELECT target_version FROM network_patch_baselines WHERE id=?", (bid,), one=True)["target_version"] == "1.4.2"
    ok("baseline CRUD: create, validation (vendor, min <= target), update")

    rows = {d["name"]: d for d in N.devices()}
    assert "app-srv" not in rows and rows["fw-edge"]["compliance"] == "Update Available" and rows["fgt-branch"]["compliance"] == "Behind Baseline"
    assert rows["core-sw"]["compliance"] == "Compliant" and rows["edge-vyos"]["compliance"] == "Unknown Version" and rows["pano1"]["compliance"] == "Update Available"
    assert rows["fgt-branch"]["current"] == "7.0.12" and rows["fw-edge"]["current"] == "10.2.9-h1"
    ov = c.get("/netpatch").text; assert "fw-edge" in ov and "Behind Baseline" in ov and "app-srv" not in ov
    ok("live CMDB compliance across vendors: Compliant / Update Available / Behind Baseline / Unknown Version; servers excluded")

    r = P("/netpatch/groups/save", {"id": "0", "name": "Edge firewalls", "ring": "Prod-Secondary", "maint_window": "Sunday 02:00-04:00", "org_id": str(A), "assets": [str(FW), str(FG), str(PANO), str(SRV)]})
    g = q("SELECT * FROM network_patch_groups WHERE name='Edge firewalls'", one=True); assert g and g["ring"] == "Prod-Secondary"
    assert sorted(m["asset_id"] for m in q("SELECT asset_id FROM network_patch_group_members WHERE group_id=?", (g["id"],))) == sorted([FW, FG, PANO])
    P("/netpatch/groups/save", {"id": str(g["id"]), "name": "Edge firewalls", "ring": "Bogus", "assets": [str(FW), str(PANO)]})
    g = q("SELECT * FROM network_patch_groups WHERE id=?", (g["id"],), one=True); assert g["ring"] == "Lab" and len(q("SELECT * FROM network_patch_group_members WHERE group_id=?", (g["id"],))) == 2
    ok("group CRUD: ring, window, members limited to network devices")

    # ---- Panorama guardrail
    fw = q("SELECT * FROM assets WHERE id=?", (FW,), one=True)
    assert N.manager_for(fw)["id"] == PANO
    assert N.guardrail(fw, "11.1.4")[0] and N.guardrail(fw, "11.1.3")[0]
    okg, why = N.guardrail(fw, "11.2.0"); assert not okg and "pano1" in why and "equal or higher" in why
    pano = q("SELECT * FROM assets WHERE id=?", (PANO,), one=True); assert N.guardrail(pano, "11.1.6")[0]
    ex("UPDATE assets SET os_version='PAN-OS 11.1.0' WHERE id=?", (FW,)); assert not N.guardrail(pano, "10.2.9")[0]; ex("UPDATE assets SET os_version='PAN-OS 10.2.9-h1' WHERE id=?", (FW,))
    assert N.guardrail(q("SELECT * FROM assets WHERE id=?", (OTHER,), one=True), "12.1.0")[0]   # other org: no Panorama, standalone
    r = P("/netpatch/plans/new", {"asset_id": str(FW), "target_version": "11.1.6"}); pid = int(re.search(r"/netpatch/plans/(\d+)", r.headers["location"]).group(1))
    p = q("SELECT * FROM network_patch_plans WHERE id=?", (pid,), one=True); assert p["status"] == "blocked" and "Upgrade Panorama first" in p["blocked_reason"]
    assert "Cannot approve" in P(f"/netpatch/plans/{pid}/transition", {"action": "approve"}).headers["location"].replace("%20", " ")
    ex("UPDATE assets SET os_version='' WHERE id=?", (PANO,)); assert "no known PAN-OS version" in N.guardrail(fw, "10.2.10")[1]; ex("UPDATE assets SET os_version='PAN-OS 11.1.4' WHERE id=?", (PANO,))
    # manual override to "no Panorama" is not possible for a different Panorama type; set explicit manager then upgrade Panorama
    P("/netpatch/managers/save", {"asset_id": str(FW), "manager_asset_id": str(FG)}); assert not q("SELECT 1 FROM network_patch_managers", one=True)
    P("/netpatch/managers/save", {"asset_id": str(FW), "manager_asset_id": str(PANO)}); assert q("SELECT manager_asset_id FROM network_patch_managers WHERE asset_id=?", (FW,), one=True)["manager_asset_id"] == PANO
    ex("UPDATE assets SET os_version='PAN-OS 11.1.6' WHERE id=?", (PANO,))
    P(f"/netpatch/plans/{pid}/transition", {"action": "recheck"}); assert q("SELECT status FROM network_patch_plans WHERE id=?", (pid,), one=True)["status"] == "planned"
    ok("Panorama guardrail: blocks firewall target above Panorama, allows equal/lower, unknown Panorama version blocks, Panorama cannot drop below managed firewalls, override + recheck")

    # ---- lifecycle
    def st(): return q("SELECT * FROM network_patch_plans WHERE id=?", (pid,), one=True)
    assert "not ticked" in P(f"/netpatch/plans/{pid}/transition", {"action": "start"}).headers["location"].replace("%20", " ") or st()["status"] == "planned"
    assert st()["status"] == "planned"
    P(f"/netpatch/plans/{pid}/transition", {"action": "approve"}); assert st()["status"] == "approved" and st()["approved_by"] == "padm"
    P(f"/netpatch/plans/{pid}/transition", {"action": "start"}); assert st()["status"] == "approved"   # pre-flight not ticked
    pre, post = N.checklist("panos")
    P(f"/netpatch/plans/{pid}/checks", {**{"pre_" + k: "1" for k, _ in pre}}); P(f"/netpatch/plans/{pid}/transition", {"action": "start"}); assert st()["status"] == "in_progress"
    P(f"/netpatch/plans/{pid}/transition", {"action": "complete"}); assert st()["status"] == "in_progress"   # post-flight not ticked
    P(f"/netpatch/plans/{pid}/checks", {**{"pre_" + k: "1" for k, _ in pre}, **{"post_" + k: "1" for k, _ in post}})
    P(f"/netpatch/plans/{pid}/transition", {"action": "complete", "update_cmdb": "1", "notes": "done in window"}); assert st()["status"] == "completed"
    assert q("SELECT os_version FROM assets WHERE id=?", (FW,), one=True)["os_version"] == "PAN-OS 11.1.6"
    assert {d["name"]: d for d in N.devices()}["fw-edge"]["compliance"] == "Compliant"
    trail = [l["action"] for l in q("SELECT action FROM network_patch_audit WHERE plan_id=? ORDER BY id", (pid,))]
    assert trail[0].startswith("plan created") and any(a.startswith("approve") for a in trail) and any(a.startswith("start") for a in trail) and trail[-1].startswith("complete")
    pg = c.get(f"/netpatch/plans/{pid}").text; assert "Audit trail" in pg and "Runbook" in pg and "fw-edge" in pg
    rbt = c.get(f"/netpatch/plans/{pid}/runbook.txt"); assert rbt.status_code == 200 and "Upgrade steps" in rbt.text and "pano1" in rbt.text
    ok("plan lifecycle: planned -> approved -> in_progress (pre-flight gated) -> completed (post-flight gated), CMDB updated, audit trail, runbook page + txt")

    r = P("/netpatch/plans/new", {"asset_id": str(FG)}); p2 = int(re.search(r"/netpatch/plans/(\d+)", r.headers["location"]).group(1))
    assert q("SELECT target_version, status FROM network_patch_plans WHERE id=?", (p2,), one=True) == {"target_version": "7.4.5", "status": "planned"}
    r = P(f"/netpatch/plans/{p2}/change", {}); ch = q("SELECT * FROM changes ORDER BY id DESC LIMIT 1", one=True)
    assert ch["status"] == "Draft" and "fgt-branch" in ch["title"] and "Upgrade steps" in ch["description"] and q("SELECT change_id FROM network_patch_plans WHERE id=?", (p2,), one=True)["change_id"] == ch["id"]
    P(f"/netpatch/plans/{p2}/transition", {"action": "approve"}); assert q("SELECT status FROM network_patch_plans WHERE id=?", (p2,), one=True)["status"] == "planned"   # change still Draft
    ex("UPDATE changes SET status='Approved' WHERE id=?", (ch["id"],)); P(f"/netpatch/plans/{p2}/transition", {"action": "approve"})
    fpre, _fpost = N.checklist("fortigate"); P(f"/netpatch/plans/{p2}/checks", {"pre_" + k: "1" for k, _ in fpre}); P(f"/netpatch/plans/{p2}/transition", {"action": "start"})
    P(f"/netpatch/plans/{p2}/transition", {"action": "rollback", "notes": ""}); assert q("SELECT status FROM network_patch_plans WHERE id=?", (p2,), one=True)["status"] == "in_progress"
    P(f"/netpatch/plans/{p2}/transition", {"action": "rollback", "notes": "HA failed to sync; booted previous image"})
    assert q("SELECT status, rollback_notes FROM network_patch_plans WHERE id=?", (p2,), one=True)["status"] == "rolled_back"
    ok("change drafted + linked (Draft change blocks approval), rollback needs notes -> rolled_back")

    r = P(f"/netpatch/groups/{g['id']}/plan", {}); assert r.status_code == 303
    gp = q("SELECT a.name, p.status FROM network_patch_plans p JOIN assets a ON a.id=p.asset_id WHERE p.group_id=?", (g["id"],))
    assert gp == [] or all(x["name"] in ("pano1", "fw-edge") for x in gp)
    ok("group 'Plan upgrades' only plans devices behind baseline")

    # ---- reports
    t = c.get("/netpatch/report.csv?by=device").text; rr = list(csv.reader(io.StringIO(t)))
    assert rr[0][:3] == ["Device", "Ip", "Vendor"] and {x[0] for x in rr[1:]} >= {"fw-edge", "fgt-branch", "core-sw", "edge-vyos", "pano1"} and "app-srv" not in t
    tv = list(csv.reader(io.StringIO(c.get("/netpatch/report.csv?by=vendor").text))); assert [x[0] for x in tv[1:]] == sorted([x[0] for x in tv[1:]], key=str.lower)
    tg = c.get("/netpatch/report.csv?by=group").text; assert "Edge firewalls" in tg and "(no group)" in tg
    j = c.get("/netpatch/report.json").json(); assert j["summary"]["devices"] >= 5 and {"devices", "by_group", "by_vendor"} <= set(j)
    assert any(d["device"] == "fgt-branch" and d["compliance"] == "Behind Baseline" for d in j["devices"])
    ok("reports: per-device / per-group / per-vendor CSV + JSON export")

    # ---- CSRF
    n0 = len(q("SELECT * FROM network_patch_baselines"))
    r = c.post("/netpatch/baselines/save", data={"id": "0", "vendor": "aruba", "target_version": "10.13.1"}, follow_redirects=False)
    assert r.status_code in (400, 403) and len(q("SELECT * FROM network_patch_baselines")) == n0
    ok("CSRF: POST without token rejected")

    # ---- RBAC + tenancy
    login("viewer")
    assert c.get("/netpatch").status_code == 200 and "fw-otherorg" not in c.get("/netpatch").text
    vt = c.get("/netpatch").text; assert "Plan upgrade" not in vt and "Save baseline" not in vt
    assert P("/netpatch/baselines/save", {"id": "0", "vendor": "aruba", "target_version": "10.13.1", "org_id": str(A)}).status_code == 403
    assert P("/netpatch/plans/new", {"asset_id": str(SW), "target_version": "4.32.0F"}).status_code == 403
    assert P(f"/netpatch/plans/{p2}/transition", {"action": "approve"}).status_code == 403
    assert len(q("SELECT * FROM network_patch_baselines")) == n0
    ok("RBAC: viewer (Auditor) can read, cannot create baselines / plans / transitions")
    login("neteng")
    assert P("/netpatch/baselines/save", {"id": "0", "vendor": "aruba", "target_version": "10.13.1", "org_id": str(A)}).status_code == 303
    r = P("/netpatch/plans/new", {"asset_id": str(SW), "target_version": "4.32.0F"}); assert r.status_code == 303
    assert P("/netpatch/plans/new", {"asset_id": str(OTHER), "target_version": "11.0.0"}).status_code in (403, 404)
    assert not q("SELECT 1 FROM network_patch_plans WHERE asset_id=?", (OTHER,), one=True)
    ok("RBAC: Network engineer can create baselines + plans in its org, not for another org's device")
    for path in ("/netpatch", "/netpatch?tab=baselines", "/netpatch?tab=groups", "/netpatch?tab=plans", "/netpatch?tab=reports"): assert c.get(path).status_code == 200, path
    ok("all tabs render")
print("ALL PASS")
