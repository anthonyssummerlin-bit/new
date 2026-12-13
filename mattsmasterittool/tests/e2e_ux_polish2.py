"""UX polish pass 2: ServiceNow-style record forms (CMDB item, KB, new change), friendly bad-URL errors,
phone layout (stacked list cards, compact top bar) and list quick-filter. Usage: BASE."""
import os, re, sys, sqlite3, httpx
sys.path.insert(0, ".")
from tests.isolation import require_isolated; require_isolated()
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1)
db = sqlite3.connect(os.environ["E2E_DB"], timeout=30)
def ok(m): print("PASS", m)
adm = httpx.Client(base_url=B, follow_redirects=True, timeout=60, headers={"Accept": "text/html"})
assert "Sign out" in adm.post("/login", data={"username": "admin", "password": pw}).text

# record forms
aid = db.execute("SELECT id FROM assets ORDER BY id LIMIT 1").fetchone()[0]
t = adm.get(f"/assets/{aid}").text
assert 'class="rec-hdr"' in t and "Configuration item" in t and 'form="assetform"' in t and ">Update<" in t; ok("CMDB item opens as a record: header bar with kind, title and Update")
assert re.search(r'<label for="f_name">Name \*</label><input id="f_name" name="name"[^>]*required', t) and 'list="asset_types"' in t; ok("CMDB fields have real labels; name required; type suggestions")
assert ">Submit<" in adm.get("/assets/0").text; ok("new CMDB item says Submit")
t = adm.get("/kb/new").text
assert all(f'for="kb_{k}"' in t for k in ("title", "kind", "status", "owner", "tags", "body", "note")) and "Knowledge article" in t; ok("KB editor has labelled fields in the record layout")
t = adm.get("/changes/new").text
assert "Change request" in t and 'name="impl_plan"' in t and 'name="test_plan"' in t and 'name="start"' in t and 'type="datetime-local"' in t and "Backout plan" in t; ok("New change opens a real form (was a raw error page)")
assert 'href="/changes/new"' in adm.get("/changes").text; ok("Changes list links to the New change form")
r = adm.post("/changes/new", data={"title": "UX2 e2e change", "start": "2027-01-12T22:00", "end": "2027-01-12T23:00", "owner_group": "Network", "risk": "Low",
                                   "impl_plan": "step 1", "test_plan": "ping", "backout": "revert"})
assert r.status_code == 200 and "/changes/" in str(r.url) and db.execute("SELECT status FROM changes WHERE title='UX2 e2e change'").fetchone()[0] in ("Pending Approval", "Draft"); ok("submitting the form creates the change (Pending Approval, or Draft with readiness notes)")

# friendly errors for bad URLs / bad posts
r = adm.get("/changes/notanumber")
assert r.status_code == 404 and "Not found" in r.text and "<style>" in r.text and "Form could not be submitted" not in r.text; ok("bad id in URL gives the styled 404 page")
r = adm.post("/changes/new", data={"risk": "Low"})  # title missing
assert r.status_code == 400 and "Please check your input" in r.text and "Go back" in r.text; ok("incomplete form post gives the styled 400 page")

# phone layout + list tools are in the shell
t = adm.get("/assets").text
css = adm.get("/static/mmit.css").text  # 0.36: shell CSS lives in the cached static stylesheet
assert "mmit.css" in t and "@media (max-width:640px)" in css and "table.stack" in css and "list-tools" in t and 'class="mbrand"' in t; ok("phone layout: stacked list cards, compact top bar")
assert 'class="uname"' in t and "umenu" in t; ok("theme picker lives in the user menu; user name collapses on phones")
db.execute("DELETE FROM changes WHERE title='UX2 e2e change'"); db.commit(); print("ALL UX POLISH 2 PASS")
