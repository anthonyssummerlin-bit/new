"""ITIL Change Enablement e2e: readiness before approval, risk-based change authority, no hand-set Approved, risk assessment
re-routes approvals, approvals reset when type/risk change after approval, change freezes, emergency changes with retrospective
authorization, close codes, PIR, closed records read-only, standard change models (pre-authorized, e-signed, 12-month review, edit
resets), incidents caused by a change, unauthorized change detection (drift outside an authorized window), metrics, bulk edits obey
the policy, staff-only pages, tenant isolation. Usage: tests/e2e_itil_change.py BASE"""
import os, re, sys, sqlite3, datetime as dt, httpx
sys.path.insert(0, ".")
from tests.isolation import require_isolated; require_isolated()
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1)
H = {"Accept": "text/html"}
def ok(m): print("PASS", m)
def S(n, p):
    s = httpx.Client(base_url=B, follow_redirects=True, timeout=60, headers=H); assert "Sign out" in s.post("/login", data={"username": n, "password": p}).text, n; return s
adm = S("admin", pw); db = sqlite3.connect(os.environ["E2E_DB"], timeout=30); db.row_factory = sqlite3.Row
P = "Itil-e2e-Pass-78!"
prev_enforce = (db.execute("SELECT v FROM settings WHERE k='approvals_enforce'").fetchone() or ["off"])[0]
adm.post("/approvals/policy", data={"enforce": "on"})   # real e-signatures + separation of duties for this suite
for n, g in (("itil_net", "Network"), ("itil_net2", "Network"), ("itil_isso", "ISSO"), ("itil_cust", "Customer"), ("itil_bnet", "Network")):
    adm.post("/users/save", data={"username": n, "password": P, "name": n.title(), "email": f"{n}@e2e.local", "groups": g})
for o in ("ITIL Org A", "ITIL Org B"): adm.post("/orgs/new", data={"name": o})
OA, OB = (db.execute("SELECT id FROM orgs WHERE name=?", (o,)).fetchone()[0] for o in ("ITIL Org A", "ITIL Org B"))
for un, o, r in (("itil_net", OA, "operator"), ("itil_net2", OA, "operator"), ("itil_isso", OA, "isso"), ("itil_cust", OA, "viewer"), ("itil_bnet", OB, "tenant_admin")): adm.post(f"/orgs/{o}/member", data={"username": un, "role": r})
net, net2, isso = S("itil_net", P), S("itil_net2", P), S("itil_isso", P)
row = lambda cid: db.execute("SELECT * FROM changes WHERE id=?", (cid,)).fetchone()
steps = lambda cid: [(r["group_name"], r["decision"]) for r in db.execute("SELECT * FROM change_approvals WHERE change_id=? ORDER BY step", (cid,))]
cid_of = lambda r: int(re.search(r"/changes/(\d+)", str(r.url)).group(1))
D = (dt.date.today() + dt.timedelta(days=30)).isoformat()

# 1. readiness: no window/plans -> Draft with the reasons; plans -> Pending Approval
r = net.post("/changes/new", data={"title": "ITIL e2e add route", "change_type": "Normal", "risk": "Low", "owner_group": "Network", "org_id": str(OA)}); cid = cid_of(r)
assert row(cid)["status"] == "Draft" and "Saved as Draft" in r.text and "backout plan" in r.text and "planned start" in r.text; ok("incomplete change saved as Draft with what's missing")
assert row(cid)["created"]; ok("created time stamped on insert (lead-time metric)")
r = net.post(f"/changes/{cid}/request"); assert row(cid)["status"] == "Draft" and "Not ready for approval" in r.text; ok("Request approval refused until ready")
r = net.post(f"/changes/{cid}/decide", data={"decision": "Approved", "password": P}); assert row(cid)["status"] == "Draft" and steps(cid)[0][1] == "Pending" and "Not ready" in r.text; ok("approving a not-ready change refused")
net.post(f"/changes/{cid}/save", data={"title": "ITIL e2e add route", "change_type": "Normal", "risk": "Low", "status": "Draft", "start": f"{D}T22:00", "end": f"{D}T23:00",
                                       "impl_plan": "1. add static route\n2. save", "backout": "remove the route", "test_plan": "ping across"})
r = net.post(f"/changes/{cid}/request"); assert row(cid)["status"] == "Pending Approval" and row(cid)["submitted_ts"]; ok("ready change -> Pending Approval")
assert steps(cid) == [("Network", "Pending")]; ok("Normal/Low -> peer review by the owning team only")
assert db.execute("SELECT count(*) FROM alerts WHERE kind='CHANGE_APPROVAL_REQUESTED' AND message LIKE ?", (f"Change #{cid} %",)).fetchone()[0] >= 1; ok("approval request notification recorded (in-app; no sinks configured)")

# 2. nobody sets Approved by hand (record Save, status endpoint, bulk)
r = net.post(f"/changes/{cid}/status", data={"status": "Approved"}); assert row(cid)["status"] == "Pending Approval" and "change authority" in r.text; ok("state Approved refused via status")
r = net.post(f"/changes/{cid}/status", data={"status": "In Progress"}); assert row(cid)["status"] == "Pending Approval" and "Not authorized" in r.text; ok("unauthorized normal change can't start")
r = adm.post("/changes/bulk", data={"ids": str(cid), "action": "state", "status": "Approved"}); assert row(cid)["status"] == "Pending Approval" and "not allowed by change policy" in r.text; ok("bulk state edit obeys the policy")

# 3. risk assessment -> High -> route owner -> ISSO -> CAB, and High needs a test plan
r = net.post(f"/changes/{cid}/risk", data={"outage": "outage", "tested": "no", "backout": "hard", "done": "first", "hours": "business"})
assert row(cid)["risk"] == "High" and row(cid)["risk_score"] >= 8 and "High" in r.text; ok(f"risk questionnaire -> High (score {row(cid)['risk_score']})")
assert [g for g, _ in steps(cid)] == ["Network", "ISSO", "Admin"]; ok("High risk re-routed: owning team -> ISSO -> CAB")
r = net.post(f"/changes/{cid}/risk", data={"outage": "degraded", "tested": "yes", "backout": "documented", "done": "once", "hours": "off"})
assert row(cid)["risk"] == "Medium" and [g for g, _ in steps(cid)] == ["Network", "ISSO"]; ok("Medium risk: owning team -> ISSO")
assert "approve your own" in net.post(f"/changes/{cid}/decide", data={"decision": "Approved", "password": P}).text; ok("requester can't approve their own change (SoD)")
for s in (net2, isso): s.post(f"/changes/{cid}/decide", data={"decision": "Approved", "password": P, "comment": "ok"})
assert row(cid)["status"] == "Approved" and row(cid)["approved_ts"]; ok("approved by the change authority (approved time stamped)")
r = net.post(f"/changes/{cid}/save", data={"title": "ITIL e2e add route", "change_type": "Normal", "risk": "High", "status": "Approved", "start": f"{D}T22:00", "end": f"{D}T23:00", "backout": "remove the route", "test_plan": "ping across"})
assert row(cid)["status"] == "Pending Approval" and all(d == "Pending" for _, d in steps(cid)) and len(steps(cid)) == 3 and "re-routed" in r.text; ok("risk raised after approval -> approvals reset and re-routed")
for s, p_ in ((net2, P), (isso, P), (adm, pw)): s.post(f"/changes/{cid}/decide", data={"decision": "Approved", "password": p_})
assert row(cid)["status"] == "Approved"; ok("re-authorized by owner, ISSO and CAB")

# 4. freeze blocks normal work; emergency still allowed
fs, fe = f"{D} 00:00", f"{D} 23:59"
r = adm.post("/change/freeze/save", data={"name": "ITIL e2e freeze", "start": fs.replace(" ", "T"), "end": fe.replace(" ", "T"), "reason": "e2e"}); assert "Freeze saved" in r.text and f"#{cid}" in r.text; ok("freeze saved and lists the planned changes inside it")
r = net.post(f"/changes/{cid}/status", data={"status": "In Progress"}); assert row(cid)["status"] == "Approved" and "change freeze" in r.text; ok("normal change can't start inside a freeze")
assert "ITIL e2e freeze" in adm.get(f"/calendar?ym={D[:7]}").text; ok("freeze shown on the change schedule")
r = net.post("/changes/new", data={"title": "ITIL e2e in freeze", "change_type": "Normal", "risk": "Low", "owner_group": "Network", "start": f"{D}T10:00", "end": f"{D}T11:00", "impl_plan": "x", "backout": "y", "org_id": str(OA)})
assert row(cid_of(r))["status"] == "Draft" and "change freeze" in r.text; ok("new change in a freeze stays Draft")
net.post(f"/changes/{cid}/schedule", data={"start": f"{D}T22:00".replace(D, (dt.date.fromisoformat(D) + dt.timedelta(days=1)).isoformat()), "end": (dt.date.fromisoformat(D) + dt.timedelta(days=1)).isoformat() + "T23:00"})
r = net.post(f"/changes/{cid}/status", data={"status": "In Progress"}); assert row(cid)["status"] == "In Progress" and row(cid)["actual_start"]; ok("moved out of the freeze -> implementation starts (actual start recorded)")

# 5. close codes + PIR
r = net.post(f"/changes/{cid}/close", data={"close_code": "Backed out", "close_notes": ""}); assert row(cid)["status"] == "In Progress" and "Close notes are required" in r.text; ok("failed closure needs notes")
r = net.post(f"/changes/{cid}/close", data={"close_code": "Backed out", "close_notes": "route flapped, removed"}); c = row(cid)
assert c["status"] == "Failed - Backed Out" and c["close_code"] == "Backed out" and c["closed_ts"] and c["pir_status"] == "Required"; ok("closed as Failed - Backed Out with code; PIR required")
r = net.post(f"/changes/{cid}/status", data={"status": "Draft"}); assert row(cid)["status"] == "Failed - Backed Out" and "be reopened" in r.text; ok("closed change can't be reopened")
net.post(f"/changes/{cid}/save", data={"title": "rewritten", "change_type": "Normal", "risk": "Low", "status": "Failed - Backed Out", "backout": "", "note": "late note"})
assert row(cid)["title"] == "ITIL e2e add route" and row(cid)["risk"] == "High" and db.execute("SELECT count(*) FROM change_notes WHERE change_id=? AND note='late note'", (cid,)).fetchone()[0] == 1; ok("closed record is read-only except work notes")
assert net.post(f"/changes/{cid}/save", data={"note": "note only"}).status_code == 200 and db.execute("SELECT count(*) FROM change_notes WHERE change_id=? AND note='note only'", (cid,)).fetchone()[0] == 1 and "fieldset disabled" in net.get(f"/changes/{cid}").text; ok("closed record form is disabled; a note-only Save works")
r = net.post(f"/changes/{cid}/pir", data={"pir_outcome": "Not met", "pir_notes": ""}); assert row(cid)["pir_status"] == "Required"; ok("PIR needs notes")
net.post(f"/changes/{cid}/pir", data={"pir_outcome": "Not met", "pir_notes": "test in lab first next time"}); assert row(cid)["pir_status"] == "Done" and row(cid)["pir_by"] == "itil_net"; ok("PIR recorded")

# 6. emergency: start before authorization -> retrospective ECAB approval, PIR always
r = net.post("/changes/new", data={"title": "ITIL e2e emergency block attacker", "change_type": "Emergency", "risk": "High", "owner_group": "Network", "start": f"{D}T12:00", "end": f"{D}T13:00", "org_id": str(OA)}); eid = cid_of(r)
assert row(eid)["status"] == "Pending Approval" and steps(eid) == [("Admin", "Pending")]; ok("emergency goes to the ECAB (Admin) even with no plans, inside a freeze")
net.post(f"/changes/{eid}/status", data={"status": "In Progress"}); assert row(eid)["status"] == "In Progress" and row(eid)["retro"] == 1; ok("emergency started before authorization -> retrospective flag")
assert db.execute("SELECT count(*) FROM alerts WHERE kind='CHANGE_EMERGENCY_STARTED' AND message LIKE ?", (f"%#{eid} %",)).fetchone()[0] == 1; ok("emergency start alert")
net.post(f"/changes/{eid}/close", data={"close_code": "Successful"}); assert row(eid)["status"] == "Completed" and row(eid)["pir_status"] == "Required"; ok("emergency closed Successful still needs a PIR")
adm.post(f"/changes/{eid}/decide", data={"decision": "Approved", "password": pw}); assert row(eid)["status"] == "Completed" and row(eid)["approved_ts"]; ok("retrospective ECAB approval keeps the Completed state")
m = adm.get("/change/metrics").text; assert "PIRs outstanding" in m and f"CHG{eid:07d}" in m; ok("metrics lists the outstanding PIR")

# 7. standard change catalog
ms = db.execute("SELECT * FROM change_models WHERE starter=1").fetchall(); assert len(ms) == 4 and all(x["status"] == "Proposed" for x in ms); ok("4 starter models seeded as Proposed (not pre-authorized until approved)")
mid = ms[0]["id"]
r = net.post(f"/change/models/{mid}/use", data={"start": f"{D}T09:00"}); assert "not approved" in r.text; ok("unapproved model can't be used")
r = adm.post(f"/change/models/{mid}/approve", data={"password": "wrong", "decision": "Approved"}); assert db.execute("SELECT status FROM change_models WHERE id=?", (mid,)).fetchone()[0] == "Proposed" and "password" in r.text; ok("model approval needs the e-sign password")
adm.post(f"/change/models/{mid}/approve", data={"password": pw, "decision": "Approved"}); mm = db.execute("SELECT * FROM change_models WHERE id=?", (mid,)).fetchone()
assert mm["status"] == "Approved" and mm["review_due"] == (dt.date.today() + dt.timedelta(days=365)).isoformat() and mm["esign_id"]; ok("model approved with e-signature, review due in 12 months")
r = net.post(f"/change/models/{mid}/use", data={"start": f"{D}T09:00"}); assert "change freeze" in r.text; ok("standard change still respects freezes")
D2 = (dt.date.fromisoformat(D) + dt.timedelta(days=3)).isoformat()
r = net.post(f"/change/models/{mid}/use", data={"title": "edge-fw-1", "start": f"{D2}T09:00", "org_id": str(OA)}); sid = cid_of(r); s_ = row(sid)
assert s_["status"] == "Scheduled" and s_["change_type"] == "Standard" and s_["model_id"] == mid and steps(sid) == [] and s_["impl_plan"] and s_["end"] == f"{D2} 13:00"; ok("standard change scheduled with no approval wait (pre-authorized), plans from the model")
assert "Pre-authorized" in net.get(f"/changes/{sid}").text; ok("record shows the pre-authorization")
net.post(f"/changes/{sid}/status", data={"status": "In Progress"}); net.post(f"/changes/{sid}/close", data={"close_code": "Successful"}); assert row(sid)["status"] == "Completed" and row(sid)["pir_status"] is None; ok("standard change implemented and closed; no PIR needed")
net.post("/change/models/save", data={"mid": str(mid), "name": mm["name"], "impl_plan": mm["impl_plan"] + "\n4. extra step", "backout": mm["backout"], "owner_group": "Network"})
assert db.execute("SELECT status FROM change_models WHERE id=?", (mid,)).fetchone()[0] == "Proposed"; ok("editing a model sends it back for approval")
assert "not approved" in net.post(f"/change/models/{mid}/use", data={"start": f"{D2}T15:00"}).text; ok("edited model no longer pre-authorizes")
db.execute("UPDATE change_models SET status='Approved', review_due='2000-01-01', created_by='someone' WHERE id=?", (mid,)); db.commit()
assert "not approved" in net.post(f"/change/models/{mid}/use", data={"start": f"{D2}T15:00"}).text; ok("model past its review date no longer pre-authorizes")
r = net.post("/change/models/save", data={"name": "ITIL e2e model", "impl_plan": "do", "backout": "undo", "owner_group": "Network"}); nm = db.execute("SELECT * FROM change_models WHERE name='ITIL e2e model'").fetchone()
assert nm["status"] == "Proposed" and nm["created_by"] == "itil_net"; assert net.post(f"/change/models/{nm['id']}/approve", data={"password": P}).status_code == 403; ok("staff propose models; only an Admin approves")

# 8. incidents caused by a change + metrics
tid = db.execute("INSERT INTO tickets(title,status,priority,group_name,org_id) VALUES('ITIL e2e outage after change','New','P2','Network',?)", (OA,)).lastrowid; db.commit()
net.post(f"/changes/{sid}/incident", data={"ticket_id": tid}); assert db.execute("SELECT count(*) FROM change_incidents WHERE change_id=? AND ticket_id=?", (sid, tid)).fetchone()[0] == 1 and row(sid)["pir_status"] == "Required"; ok("caused incident linked; PIR becomes required")
assert f"#{tid}" in net.get(f"/changes/{sid}").text; ok("caused incident shown on the change")
m = adm.get("/change/metrics?days=30").text
for k in ("change success rate", "emergency changes", "avg time to approve", "changes that caused incidents", "unauthorized changes"): assert k in m, k
ok("metrics page: success rate, emergency %, lead time, caused incidents, unauthorized changes")

# 9. unauthorized change detection: an approved change whose window hasn't opened doesn't cover drift
aid = db.execute("INSERT INTO assets(name,type,ip,status,org_id) VALUES('itil-e2e-sw','Switch','10.78.0.9','Active',?)", (OA,)).lastrowid; db.commit()
base = "hostname itil\ninterface Gi0/1\n description uplink\n"
adm.post(f"/netcfg/{aid}/upload", data={"text": base, "note": "baseline"})
r = net.post("/changes/new", data={"title": "ITIL e2e future switch change", "change_type": "Normal", "risk": "Low", "owner_group": "Network", "start": f"{D2}T22:00", "end": f"{D2}T23:00", "impl_plan": "x", "backout": "y", "org_id": str(OA)}); fid = cid_of(r)
net.post(f"/changes/{fid}/items", data={"assets": [str(aid)]}); net2.post(f"/changes/{fid}/decide", data={"decision": "Approved", "password": P}); assert row(fid)["status"] == "Approved"
adm.post(f"/netcfg/{aid}/upload", data={"text": base + "username backdoor privilege 15\n", "note": "sneaky"})
d = db.execute("SELECT * FROM cfg_drift WHERE asset_id=? ORDER BY id DESC", (aid,)).fetchone(); assert d and d["expected"] == 0 and d["change_id"] is None; ok("drift before the approved window opens = unauthorized change")
assert "itil-e2e-sw" in adm.get("/change/metrics").text; ok("unauthorized change listed on Change metrics")
db.execute("UPDATE changes SET start=datetime('now','localtime','-10 minutes'), end=datetime('now','localtime','+1 hour') WHERE id=?", (fid,)); db.commit()
adm.post(f"/netcfg/{aid}/upload", data={"text": base + "username backdoor privilege 15\nntp server 10.0.0.1\n", "note": "in window"})
d = db.execute("SELECT * FROM cfg_drift WHERE asset_id=? ORDER BY id DESC", (aid,)).fetchone(); assert d["expected"] == 1 and d["change_id"] == fid; ok("drift inside the authorized window = expected, linked to the change")

# 10. pages, roles, tenancy
for p in ("/change/models", "/change/policy", "/change/metrics", "/calendar", "/changes", "/changes?view=cards", f"/changes/{cid}", f"/changes/{eid}", f"/changes/{sid}"):
    assert adm.get(p).status_code == 200, p
ok("change pages render")
cust = S("itil_cust", P)
for p in ("/change/models", "/change/policy", "/change/metrics"): assert cust.get(p).status_code == 403, p
assert cust.post(f"/changes/{fid}/request").status_code in (403, 404) and cust.post(f"/changes/{fid}/close", data={"close_code": "Successful"}).status_code in (403, 404); ok("customers can't use change control pages or actions")
assert net.post("/change/freeze/save", data={"name": "x", "start": "2031-01-01T00:00", "end": "2031-01-02T00:00"}).status_code == 403; ok("only Admin manages freezes")
bn = S("itil_bnet", P)
for path, data in ((f"/changes/{fid}/request", {}), (f"/changes/{fid}/risk", {"outage": "none"}), (f"/changes/{fid}/close", {"close_code": "Successful"}), (f"/changes/{sid}/pir", {"pir_outcome": "Objectives met", "pir_notes": "x"}), (f"/changes/{sid}/incident", {"ticket_id": tid})):
    assert bn.post(path, data=data).status_code == 404, path
ok("another customer's user can't act on these changes (404)")
db.execute("DELETE FROM change_freeze WHERE name='ITIL e2e freeze'"); db.commit(); adm.post("/approvals/policy", data={"enforce": prev_enforce})
print("ALL ITIL CHANGE PASS")
