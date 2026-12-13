"""RS-148: network-device patching compliance in the Customer report (/reports/customer + XLSX) and the audit evidence package
(network/network_patching_compliance.csv, network/network_upgrade_plans.csv). Org-scoped counts, no cross-customer leak, no secrets."""
import os, sys, tempfile, re, io, csv, json, zipfile
D = tempfile.mkdtemp(prefix="rs148-"); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, q, now
from app.p4 import netpatch as N
def ok(m): print("PASS", m)
PW = "Pw-12345678!x"

with TestClient(app, raise_server_exceptions=True) as c:
    A = ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", ("Rep A", None, now()))
    Bo = ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", ("Rep B", None, now()))
    E = ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", ("Rep Empty", None, now()))
    for un, grp, pa, org, role in (("padm", "Admin,Network,ISSO", 1, None, None), ("a_adm", "Admin,Network,ISSO", 0, A, "tenant_admin"),
                                  ("a_isso", "ISSO", 0, A, "tenant_admin"), ("b_isso", "ISSO", 0, Bo, "tenant_admin")):
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", (un, hashpw(PW), un, un + "@x.invalid", grp, pa))
        if org: ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", (un, org, role))

    def mk(name, vendor, model, ver, typ="Firewall", org=A, **kw):
        cols = {"name": name, "type": typ, "vendor": vendor, "model": model, "os_version": ver, "org_id": org, **kw}
        return ex(f"INSERT INTO assets({','.join(cols)}) VALUES({','.join('?' * len(cols))})", tuple(cols.values()))
    PANO = mk("ra-pano", "Palo Alto Networks", "Panorama", "PAN-OS 11.1.4", "Management")
    FW = mk("ra-fw-edge", "Palo Alto Networks", "PA-440", "PAN-OS 10.2.9-h1", snmp_community="SECRETcommRA", agent_token="tokSECRET-RA")
    FG = mk("ra-fgt", "Fortinet", "FortiGate 61E", "FortiOS v7.4.5 build0523")
    FGB = mk("ra-fgt-old", "Fortinet", "FortiGate 61E", "FortiOS v7.0.12 build0523")
    SW = mk("ra-core-sw", "Arista", "7050SX", "EOS 4.31.2F", "Switch")
    VY = mk("ra-vyos", "VyOS", "VyOS", "", "Router")
    mk("ra-app-srv", "Dell", "R740", "Rocky Linux 9.9", "Server")
    BFW = mk("rb-fw-secret-name", "Palo Alto Networks", "PA-440", "PAN-OS 10.1.0", org=Bo)
    BFG = mk("rb-fgt-secret-name", "Fortinet", "FortiGate 100F", "FortiOS v7.2.1", org=Bo)
    for org, vk, tv, mv in ((A, "panos", "11.1.6", "10.2.0"), (A, "panorama", "11.1.6", ""), (A, "fortigate", "7.4.5", "7.2.0"), (A, "vyos", "1.4.1", ""),
                           (Bo, "panos", "10.1.0", ""), (Bo, "fortigate", "7.2.1", "")):
        ex("INSERT INTO network_patch_baselines(org_id,vendor,model,target_version,min_version,updated_at,who) VALUES(?,?,?,?,?,?,?)", (org, vk, "", tv, mv, now(), "t"))
    CH = ex("INSERT INTO changes(title,change_type,risk,requester,status,org_id) VALUES(?,?,?,?,?,?)", ("RA upgrade", "Normal", "High", "t", "Draft", A))
    def plan(org, aid, vk, cur, tgt, st, reason="", ch=None, fin=None):
        return ex("INSERT INTO network_patch_plans(org_id,asset_id,vendor,current_version,target_version,change_id,status,blocked_reason,created,updated,who,finished_at) "
                  "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", (org, aid, vk, cur, tgt, ch, st, reason, now(), now(), "t", fin))
    P1 = plan(A, FW, "panos", "10.2.9-h1", "11.2.0", "blocked", "Blocked: target 11.2.0 is above managing Panorama ra-pano (11.1.4)")
    P2 = plan(A, FG, "fortigate", "7.4.5", "7.4.5", "approved", ch=CH)
    P3 = plan(A, SW, "arista", "4.31.2F", "4.32.0F", "completed", fin=now())
    PB = plan(Bo, BFW, "panos", "10.1.0", "10.1.1", "planned")

    snap = N.org_snapshot(A)
    st = {d["device"]: d["status"] for d in snap["devices"]}
    assert st == {"ra-core-sw": "No Baseline", "ra-fgt": "Compliant", "ra-fgt-old": "Behind Baseline", "ra-fw-edge": "Update Available",
                  "ra-pano": "Update Available", "ra-vyos": "Unknown Version"}, st
    s = snap["summary"]
    assert s["devices"] == 6 and s["plans_total"] == 3 and s["plans_active"] == 1 and s["plans_blocked"] == 1 and s["guardrail_blocks"] == 1, s
    assert [v["vendor"] for v in snap["by_vendor"]] == sorted([v["vendor"] for v in snap["by_vendor"]], key=str.lower)
    assert next(d for d in snap["devices"] if d["device"] == "ra-fw-edge")["managing_panorama"] == "ra-pano"
    pb = {p["plan_id"]: p for p in snap["plans"]}
    assert "Panorama" in pb[P1]["guardrail_status"] and pb[P2]["guardrail_status"] == "OK" and pb[P2]["linked_change"] == CH and pb[P3]["completed"], pb
    e = N.org_snapshot(E); assert e["devices"] == [] and e["plans"] == [] and e["summary"]["devices"] == 0 and e["summary"]["pct"] is None
    assert N.org_snapshot(999999)["summary"]["devices"] == 0
    ok("org_snapshot: statuses, plan counts, guardrail blocks, alphabetical vendors, managing Panorama, empty / unknown org safe")

    def login(un):
        c.cookies.clear(); t = c.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', t)
        c.post("/login", data={"username": un, "password": PW, **({"csrf_token": m.group(1)} if m else {})})

    # ---- customer report
    for who in ("padm", "a_adm"):
        login(who)
        r = c.get(f"/reports/customer?org={A}"); assert r.status_code == 200, (who, r.status_code)
        h = r.text; sec = h.split("Network firmware &amp; patching", 1)
        assert len(sec) == 2, who
        sec = sec[1].split("Contacts", 1)[0]
        for lab in ("Compliant", "Update Available", "Behind Baseline", "Unknown Version", "No Baseline", "Panorama guardrail"):
            assert lab in sec, (who, lab)
        assert "ra-fw-edge" in sec and "ra-pano" in sec and "rb-fw-secret-name" not in h and "rb-fgt-secret-name" not in h, who
        assert "SECRETcommRA" not in h and "tokSECRET-RA" not in h
        m = re.search(r'<div class="n">(\d+)</div><div class="l">Network devices</div>', sec); assert m and m.group(1) == "6", (who, m and m.group(1))
        x = c.get(f"/reports/customer.xlsx?org={A}"); assert x.status_code == 200
        from openpyxl import load_workbook
        wb = load_workbook(io.BytesIO(x.content))
        for sh in ("Network firmware", "Network firmware vendors", "Network firmware devices", "Network upgrade plans"): assert sh in wb.sheetnames, sh
        rows = {r[0]: r[1] for r in wb["Network firmware"].iter_rows(min_row=2, values_only=True)}
        assert rows["Network devices"] == 6 and rows["Compliant"] == 1 and rows["Behind Baseline"] == 1 and rows["Update Available"] == 2 and rows["Panorama guardrail blocks"] == 1, rows
        dump = " ".join(str(v) for ws in wb.worksheets for row in ws.iter_rows(values_only=True) for v in row)
        assert "rb-fw-secret-name" not in dump and "SECRETcommRA" not in dump and "tokSECRET-RA" not in dump
        ok(f"customer report ({who}): Network firmware & patching section + XLSX sheets with org-scoped counts, no other-customer devices, no secrets")
    login("padm")
    h = c.get(f"/reports/customer?org={E}").text; assert "Network firmware &amp; patching" in h and "No network devices or firmware baselines" in h
    assert c.get(f"/reports/customer.xlsx?org={E}").status_code == 200
    hb = c.get(f"/reports/customer?org={Bo}").text; assert "rb-fw-secret-name" in hb and "ra-fw-edge" not in hb
    login("a_adm"); assert c.get(f"/reports/customer?org={Bo}").status_code in (403, 404)
    ok("customer report: empty customer renders, customer B report excludes A, tenant admin of A cannot open B")

    # ---- evidence package
    def build(who, org):
        login(who)
        t = c.get("/evidence-package").text; assert "network_patching_compliance.csv" in t
        m = re.search(r'name="csrf-token" content="([^"]+)"', t)
        r = c.post("/evidence-package/build", data={"org_id": str(org), **({"csrf_token": m.group(1)} if m else {})}, follow_redirects=False)
        assert r.status_code in (302, 303), (who, r.status_code, r.text[:200])
        pid = q("SELECT id, fname FROM evidence_packages WHERE org_id=? ORDER BY id DESC LIMIT 1", (org,), one=True)
        z = c.get(f"/evidence-package/{pid['id']}/download"); assert z.status_code == 200
        return zipfile.ZipFile(io.BytesIO(z.content))
    z = build("a_isso", A)
    names = z.namelist()
    assert "network/network_patching_compliance.csv" in names and "network/network_upgrade_plans.csv" in names, names
    man = json.loads(z.read("manifest.json")); mp = {f["path"] for f in man["files"]}
    assert {"network/network_patching_compliance.csv", "network/network_upgrade_plans.csv"} <= mp
    rd = z.read("README.txt").decode(); assert "network_patching_compliance.csv" in rd and "network_upgrade_plans.csv" in rd
    comp = list(csv.DictReader(io.StringIO(z.read("network/network_patching_compliance.csv").decode())))
    assert list(comp[0].keys()) == ["device", "vendor", "model", "current_version", "target_baseline", "status", "managing_panorama"]
    assert {r["device"]: r["status"] for r in comp} == st and len(comp) == 6
    pl = list(csv.DictReader(io.StringIO(z.read("network/network_upgrade_plans.csv").decode())))
    assert list(pl[0].keys()) == ["plan_id", "device", "vendor", "current_version", "target_version", "status", "guardrail_status", "linked_change", "created", "completed"]
    assert sorted(int(r["plan_id"]) for r in pl) == sorted([P1, P2, P3])
    allb = b"\n".join(z.read(n) for n in names)
    for bad in (b"rb-fw-secret-name", b"rb-fgt-secret-name", b"SECRETcommRA", b"tokSECRET-RA"): assert bad not in allb, bad
    login("a_isso"); vt = re.search(r'name="csrf-token" content="([^"]+)"', c.get("/evidence-package").text)
    v = c.post("/evidence-package/verify", data={"csrf_token": vt.group(1)} if vt else {}, files={"file": ("p.zip", c.get(f"/evidence-package/{q('SELECT max(id) i FROM evidence_packages', one=True)['i']}/download").content, "application/zip")},
                               headers={"Accept": "application/json"})
    assert v.status_code == 200 and v.json()["ok"], v.text[:300]
    ok("evidence package (customer A ISSO): both network CSVs present, in manifest + README, accurate rows, no B data, no secrets, signature verifies")
    zb = build("b_isso", Bo)
    cb = list(csv.DictReader(io.StringIO(zb.read("network/network_patching_compliance.csv").decode())))
    pbb = list(csv.DictReader(io.StringIO(zb.read("network/network_upgrade_plans.csv").decode())))
    assert {r["device"] for r in cb} == {"rb-fw-secret-name", "rb-fgt-secret-name"} and [int(r["plan_id"]) for r in pbb] == [PB]
    ze = build("padm", E)
    assert ze.read("network/network_patching_compliance.csv").decode().strip() == "device,vendor,model,current_version,target_baseline,status,managing_panorama"
    ok("evidence package: customer B sees only its own devices/plans; empty customer gets header-only CSVs")
print("ALL PASS test_netpatch_reports")
