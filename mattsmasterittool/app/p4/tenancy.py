"""Multi-tenant access foundation (v2).

Global administrator access is an explicit users.platform_admin flag — never inferred from missing
membership or from the Admin group after the one-time legacy migration. Users with no org membership and no platform_admin flag are fail-closed
(empty scope). Per-tenant roles: tenant_admin, isso, operator, readonly. A user may
belong to multiple customer orgs; allowed orgs are the union of explicitly assigned
memberships plus each assigned org's intentional child subtree (parent→child only;
siblings are never inherited).

SQL rewrite via db.SCOPE_HOOK remains the list/export filter. Routes must still
authorize objects (404 on miss) and pass an explicit org_id on create — there is no
first-membership auto-stamp. Modules not yet org-scoped are locked for tenant users.
"""
import re, os, json, time, hmac, hashlib, secrets, base64, threading, contextvars, datetime as dt
import httpx
from fastapi import APIRouter, Request, Form, Depends, HTTPException
from fastapi.responses import JSONResponse, HTMLResponse
# defined before the app imports below: app.p4.apiread extends these while app.main is still loading (circular import)
SCOPES = {"assets:read": "List assets", "findings:read": "List findings / vulnerabilities", "grc:read": "RMF systems and OSCAL POA&M",
          "esign:read": "E-signature chain verification"}
EXTRA_PATHS: dict = {}   # filled by app.p4.apiread
from .. import db
from ..db import q, ex, now, hashpw
from ..main import app, user, require, render, audit
from ..main_p2 import go
from .. import cloud

router = APIRouter()

TENANT_ROLES = ("tenant_admin", "isso", "operator", "readonly")
ROLE_ALIASES = {"admin": "tenant_admin", "member": "operator", "isso": "isso", "readonly": "readonly",
                "operator": "operator", "tenant_admin": "tenant_admin"}
# Tables filtered by org_id directly. Keep narrow + high-risk; expand in later stages.
ORG_TABLES = ["assets", "tickets", "changes", "grc_systems", "vault_creds", "vs_creds", "certs", "certauto_runs", "certauto_profiles", "certauto_pushes", "certauto_signed",
              "cfg_destinations", "cfg_copies", "projects", "contracts", "budgets", "customer_contacts", "charge_codes", "stig_reviews", "asset_lifecycle", "lifecycle_previews", "lifecycle_flags", "poam_plans", "poam_items", "poam_milestone_hist",
              "cloud_accounts", "scan_policies", "scan_jobs", "mirs", "mir_dls", "subnets",
              # DCIM: tenant-owned OR shared (NULL=shared facility — see SHARED_FACILITY_TABLES)
              "dcim_sites", "dcim_rooms", "dcim_rows", "dcim_racks", "dcim_circuits", "dcim_pdus",
              "dcim_mounts",
              # Customer status page + backup monitoring (not host self-backup)
              "sp_components", "sp_incidents", "backup_sources", "backup_jobs", "kb_articles",
              # Alert history: org-owned; NULL = platform-owned (global admin only)
              "alerts",
              # Vendor records (contacts/accounts/notes): org-owned; NULL legacy/catalog = global admin only.
              # entitlements/vendor_cases are scoped through asset_id.
              "vendors",
              # On-call: NULL = unowned MSP roster (global admin only). overrides/page_log scoped via parent.
              "oncall_schedules", "esc_policies", "pages", "ipsec_tunnels", "patch_groups",
              # Network-device patching: org-owned; members / audit / managers are scoped through their parent rows.
              "network_patch_baselines", "network_patch_groups", "network_patch_plans"]
# Shared facility: NULL org_id is VISIBLE to tenants (structure only). Other NULL-org tables stay hidden.
SHARED_FACILITY_TABLES = frozenset({
    "dcim_sites", "dcim_rooms", "dcim_rows", "dcim_racks", "dcim_circuits", "dcim_pdus",
})
# Temporary-denied business modules (routes not yet tenant-safe). Not final product design —
# every business module must become tenant-accessible; global admin always sees all.
LOCKED_PREFIXES = ()  # /projects,/cloud,/finance unlocked (PR #12). /sam redirects to /licenses.

# Platform / host operations — intentionally system-global (not customer CMDB).
GLOBAL_ONLY_PREFIXES = (
    "/settings/time",   # host NTP
    "/settings/backup", # MMIT self-backup
    "/ha",              # HA snapshot/health
    "/setup",           # customer onboard + legacy assign (platform admin only)
)

# Coverage inventory (code source of truth; mirrored in docs/TENANCY.md). Values:
#   tenant — tenant-scoped + global admin all-tenant
#   shared_facility — shared NULL visible + tenant-owned + co-tenant mounts hidden
#   temporary_denied — business module locked until routes secured
#   system_only — platform/host ops, not customer CMDB
#   public — unauthenticated or intentionally public
#   token_unowned — shared-token machine API; acts only on unowned (global-admin) records
MODULE_ACCESS = {
    "/assets": "tenant", "/devices": "tenant", "/tickets": "tenant", "/changes": "tenant", "/findings": "tenant",
    "/vault": "tenant", "/scans": "tenant", "/mir": "tenant", "/ipam": "tenant",
    "/grc": "tenant", "/poam": "tenant", "/conmon": "tenant", "/certs": "tenant", "/certauto": "tenant", "/compliance": "tenant",
    "/monitoring": "tenant", "/jobs": "tenant", "/orgs": "tenant", "/contacts": "tenant", "/setup": "system_only", "/apidocs": "tenant",
    "/dcim": "shared_facility", "/topology": "tenant",
    "/cloud": "tenant", "/kb": "tenant", "/oncall": "tenant", "/m/oncall": "tenant", "/api/oncall": "token_unowned",
    "/sbom": "tenant", "/api/sbom": "tenant", "/flows": "tenant", "/api/flows": "tenant", "/vendors": "tenant", "/cases": "tenant", "/licenses": "tenant",
    "/projects": "tenant", "/finance": "tenant", "/sam": "tenant",  # /sam redirects to /licenses
    "/statuspage": "tenant", "/backups": "tenant", "/ipsec": "tenant", "/reports": "tenant", "/posture": "tenant",
    "/settings/time": "system_only", "/settings/backup": "system_only", "/ha": "system_only",
    "/status": "public", "/health": "public", "/login": "public", "/about": "public", "/legal": "public",
}

SCHEMA = """
CREATE TABLE IF NOT EXISTS orgs(id INTEGER PRIMARY KEY, name TEXT UNIQUE, parent_id INTEGER, ts TEXT);
CREATE TABLE IF NOT EXISTS org_members(username TEXT, org_id INTEGER, role TEXT DEFAULT 'operator', PRIMARY KEY(username, org_id));
CREATE TABLE IF NOT EXISTS api_clients(id INTEGER PRIMARY KEY, org_id INTEGER, name TEXT, client_id TEXT UNIQUE, secret_hash TEXT, scopes TEXT,
  created_by TEXT, ts TEXT, disabled INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS api_tokens(token_hash TEXT PRIMARY KEY, client_id TEXT, org_id INTEGER, scopes TEXT, exp REAL);
CREATE TABLE IF NOT EXISTS webhooks(id INTEGER PRIMARY KEY, org_id INTEGER, url TEXT, secret_enc TEXT, events TEXT DEFAULT '*', active INTEGER DEFAULT 1,
  created_by TEXT, ts TEXT);
CREATE TABLE IF NOT EXISTS webhook_deliveries(id INTEGER PRIMARY KEY, hook_id INTEGER, event TEXT, ts TEXT, status TEXT, code INTEGER, attempts INTEGER, body TEXT);
"""


def _budgets_per_org_unique():
    """budgets was PRIMARY KEY(fy, category) — one Cloud budget for the whole platform.
    Rebuild once so each org (and NULL platform namespace) can hold its own row per fy+category.
    Amounts preserved; no remapping of ownership. Idempotent."""
    with db.conn() as c:
        row = c.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='budgets'").fetchone()
        if not row:
            return
        sql = row[0] or ""
        cols = [r[1] for r in c.execute("PRAGMA table_info(budgets)")]
        if "org_id" not in cols:
            c.execute("ALTER TABLE budgets ADD COLUMN org_id INTEGER")
            cols.append("org_id")
        # Detect legacy composite PK on (fy, category) only — table SQL may already mention org_id
        # from a prior ADD COLUMN, which must not skip the rebuild.
        pk = [r[1] for r in c.execute("PRAGMA table_info(budgets)") if r[5]]  # pk ordinal > 0
        has_ux = c.execute("SELECT name FROM sqlite_master WHERE type='index' AND name='ux_budgets_org_fy_cat'").fetchone()
        legacy_pk = pk == ["fy", "category"] or (
            "PRIMARY KEY" in sql.upper() and "PRIMARY KEY(FY, CATEGORY)" in sql.upper().replace(" ", "")
        )
        # Also rebuild when unique index is missing (fresh schema without PK).
        if legacy_pk or not has_ux:
            # Drop conflicting index before rename if present
            c.execute("DROP INDEX IF EXISTS ux_budgets_org_fy_cat")
            c.execute("ALTER TABLE budgets RENAME TO budgets_old_pk")
            c.execute("CREATE TABLE budgets(fy INTEGER NOT NULL, category TEXT NOT NULL, amount REAL, org_id INTEGER)")
            old_cols = [r[1] for r in c.execute("PRAGMA table_info(budgets_old_pk)")]
            if "org_id" in old_cols:
                c.execute("INSERT INTO budgets(fy, category, amount, org_id) SELECT fy, category, amount, org_id FROM budgets_old_pk")
            else:
                c.execute("INSERT INTO budgets(fy, category, amount, org_id) SELECT fy, category, amount, NULL FROM budgets_old_pk")
            c.execute("DROP TABLE budgets_old_pk")
        c.execute("CREATE UNIQUE INDEX IF NOT EXISTS ux_budgets_org_fy_cat ON budgets(IFNULL(org_id,0), fy, category)")

def _vendors_per_org_unique():
    """vendors.name was globally UNIQUE (tenant B could not own a vendor named like tenant A's, and the old
    ON CONFLICT(name) upsert let any user overwrite another's contact record). Rebuild once, ids preserved,
    no data mapping: uniqueness becomes (org, name) with NULL org as its own legacy namespace. Idempotent."""
    with db.conn() as c:
        row = c.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='vendors'").fetchone()
        if row and "UNIQUE" in (row[0] or "").upper():
            cols = [r[1] for r in c.execute("PRAGMA table_info(vendors)")]
            keep = [x for x in ("id", "name", "portal_url", "phone", "email", "account_id", "notes", "api_hook", "org_id") if x in cols]
            c.execute("ALTER TABLE vendors RENAME TO vendors_old_unique")
            c.execute("CREATE TABLE vendors(id INTEGER PRIMARY KEY, name TEXT, portal_url TEXT, phone TEXT, email TEXT, account_id TEXT, notes TEXT, api_hook TEXT, org_id INTEGER)")
            c.execute(f"INSERT INTO vendors({','.join(keep)}) SELECT {','.join(keep)} FROM vendors_old_unique")
            c.execute("DROP TABLE vendors_old_unique")
        if row and "org_id" not in [r[1] for r in c.execute("PRAGMA table_info(vendors)")]:
            c.execute("ALTER TABLE vendors ADD COLUMN org_id INTEGER")
        if row: c.execute("CREATE UNIQUE INDEX IF NOT EXISTS ux_vendors_org_name ON vendors(IFNULL(org_id,0), name)")

def _cols(table):
    return {r["name"] for r in q_raw(f"PRAGMA table_info({table})")}

def _ensure_col(table, col, decl):
    if col not in _cols(table):
        with db.conn() as c:
            c.execute(f"ALTER TABLE {table} ADD COLUMN {col} {decl}")

def migrate():
    _ensure_col("users", "platform_admin", "INTEGER DEFAULT 0")
    _ensure_col("users", "active", "INTEGER DEFAULT 1")
    for t in ORG_TABLES:
        try: _ensure_col(t, "org_id", "INTEGER")
        except Exception: pass
    _budgets_per_org_unique()
    _vendors_per_org_unique()
    # MIR previously used tenant_id; mirror into org_id when org_id is null (no inventing tenants).
    try:
        if "tenant_id" in _cols("mirs") and "org_id" in _cols("mirs"):
            with db.conn() as c:
                c.execute("UPDATE mirs SET org_id=tenant_id WHERE org_id IS NULL AND tenant_id IS NOT NULL")
                if "tenant_id" in _cols("mir_dls"):
                    c.execute("UPDATE mir_dls SET org_id=tenant_id WHERE org_id IS NULL AND tenant_id IS NOT NULL")
    except Exception: pass
    # Normalize legacy role names (idempotent).
    with db.conn() as c:
        c.execute("UPDATE org_members SET role='tenant_admin' WHERE role='admin'")
        c.execute("UPDATE org_members SET role='operator' WHERE role='member' OR role IS NULL OR role=''")
        for bad in c.execute("SELECT username, org_id, role FROM org_members").fetchall():
            r = ROLE_ALIASES.get((bad["role"] or "").strip(), None)
            if r and r != bad["role"]:
                c.execute("UPDATE org_members SET role=? WHERE username=? AND org_id=?", (r, bad["username"], bad["org_id"]))
    bootstrap_platform_admin()
    _tables.clear()

LEGACY_ADMIN_MARKER = "tenancy_legacy_admin_promoted"

def parse_groups(groups):
    """Comma-separated groups as stored on users.groups — exact tokens, stripped."""
    return [g.strip() for g in (groups or "").split(",") if g.strip()]

def has_exact_group(groups, name):
    """True only when name is an exact group token (not a substring of another group)."""
    return name in parse_groups(groups)

def _get_setting(k):
    rows = q_raw("SELECT v FROM settings WHERE k=?", (k,))
    return rows[0]["v"] if rows else None

def _set_setting(k, v):
    with db.conn() as c:
        c.execute("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, v))

def bootstrap_platform_admin(force_username=None):
    """One-time legacy Admin-group → platform_admin (global admin) promotion.

    When settings.tenancy_legacy_admin_promoted is unset, grant platform_admin=1 to every
    user whose users.groups list contains the exact token Admin (comma-separated membership,
    not substring). Optional force_username / MMIT_BOOTSTRAP_PLATFORM_ADMIN is also granted
    in that same pass. Then the marker is set forever.

    After the marker is set, this never recalculates from groups — deliberate revocation
    sticks across restarts, and future users given the Admin *group* do not become global
    admins. Global admin authority is only users.platform_admin (or the /orgs grant UI).
    """
    if _get_setting(LEGACY_ADMIN_MARKER) == "1":
        return "marker-set"
    promoted = []
    for u in q_raw("SELECT username, groups, COALESCE(platform_admin,0) pa FROM users"):
        if has_exact_group(u["groups"], "Admin"):
            with db.conn() as c:
                c.execute("UPDATE users SET platform_admin=1 WHERE username=?", (u["username"],))
            promoted.append(u["username"])
    cand = (force_username or os.environ.get("MMIT_BOOTSTRAP_PLATFORM_ADMIN") or "").strip()
    if cand:
        with db.conn() as c:
            c.execute("UPDATE users SET platform_admin=1 WHERE username=?", (cand,))
        if cand not in promoted:
            promoted.append(cand)
    _set_setting(LEGACY_ADMIN_MARKER, "1")
    if promoted:
        _set_setting("tenancy_needs_platform_admin", "0")
        _set_setting("tenancy_bootstrap", "legacy-admin:" + ",".join(sorted(promoted)))
        return "legacy-admin:" + ",".join(sorted(promoted))
    _set_setting("tenancy_needs_platform_admin", "1")
    _set_setting("tenancy_bootstrap", "needs-manual")
    return "needs-manual"

# ---------------- scope resolution ----------------
_req = contextvars.ContextVar("mmit_req", default=None)
_UNSET = object()
_forced_scope = contextvars.ContextVar("mmit_forced_scope", default=_UNSET)

class as_org_scope:
    """Background/job helper: run with platform (org_id=None) or a single-tenant scope.

    Enumerate due work with q_raw (unscoped), then enter as_org_scope(policy.org_id) so
    resolve/cred lookups cannot see other tenants' assets, subnets, or secrets.
    """
    def __init__(self, org_id):
        self.org_id = org_id
        self._tok = None
    def __enter__(self):
        if self.org_id is None:
            self._tok = _forced_scope.set(None)  # platform / unscoped
        else:
            oid = int(self.org_id)
            self._tok = _forced_scope.set({"allowed": subtree([oid]), "roles": {}, "admin_orgs": set(), "deny": False, "job_org_id": oid})
        return self
    def __exit__(self, *exc):
        _forced_scope.reset(self._tok); return False

@app.middleware("http")
async def _scope_mw(request: Request, call_next):
    # Only bind the request for SCOPE_HOOK. Do not read request.session here —
    # this middleware is registered after SessionMiddleware and would run outside it.
    tok = _req.set(request)
    try:
        return await call_next(request)
    finally:
        _req.reset(tok)

def enforce_module_locks(request, u):
    """Call from user() after session is available. Locks unfinished or intentionally global modules for tenants."""
    if not u or u.get("is_platform_admin"): return
    path = request.url.path or "/"
    if any(path == p or path.startswith(p + "/") for p in GLOBAL_ONLY_PREFIXES):
        raise HTTPException(403, "Global administrator only (system configuration).")
    if any(path == p or path.startswith(p + "/") for p in LOCKED_PREFIXES):
        raise HTTPException(403, "This module is not tenant-scoped yet (or facility-shared). Ask a global administrator.")
    from .. import nav as _nav
    if _nav.is_customer_only(u) and not _nav.customer_may_open(u, path):
        raise HTTPException(403, "This page is for IT staff. Customer accounts can use Tickets, the Service catalog, the Knowledge base and the Contact directory.")

def subtree(oids):
    """Descendants of explicitly assigned org ids only (intentional hierarchy). No siblings."""
    allo = q_raw("SELECT id, parent_id FROM orgs"); out, todo = set(oids), list(oids)
    while todo:
        p = todo.pop(); kids = [o["id"] for o in allo if o["parent_id"] == p and o["id"] not in out]; out.update(kids); todo += kids
    return out

def q_raw(sql, args=()):
    with db.conn() as c: return [dict(r) for r in c.execute(sql, args).fetchall()]

def norm_role(role):
    return ROLE_ALIASES.get((role or "").strip(), "operator")

def is_platform_admin_user(username):
    r = q_raw("SELECT COALESCE(platform_admin,0) pa FROM users WHERE username=?", (username,))
    return bool(r and r[0]["pa"])

def scope_for_user(username):
    """None = platform (unscoped). Else dict with allowed/roles/admin_orgs (may be empty = deny)."""
    if is_platform_admin_user(username):
        return None
    m = q_raw("SELECT org_id, role FROM org_members WHERE username=? ORDER BY org_id", (username,))
    if not m:
        return {"allowed": set(), "roles": {}, "admin_orgs": set(), "deny": True}
    roles = {int(r["org_id"]): norm_role(r["role"]) for r in m}
    assigned = set(roles)
    allowed = subtree(assigned)
    admin_orgs = subtree([oid for oid, role in roles.items() if role == "tenant_admin"])
    return {"allowed": allowed, "roles": roles, "admin_orgs": admin_orgs, "deny": False}

def current():
    forced = _forced_scope.get()
    if forced is not _UNSET:
        return forced  # None = platform unscoped; dict = tenant
    r = _req.get()
    if r is None: return None
    st = r.scope.setdefault("state", {})
    if "mmit_scope" in st: return st["mmit_scope"]
    if "api_scope" in st: return st["api_scope"]
    uid = (r.scope.get("session") or {}).get("uid")
    if not uid: return None
    u = q_raw("SELECT username FROM users WHERE id=?", (uid,))
    sc = scope_for_user(u[0]["username"]) if u else {"allowed": set(), "roles": {}, "admin_orgs": set(), "deny": True}
    st["mmit_scope"] = sc
    return sc

_tables = {}
def tables():
    if not _tables:
        for t in [r["name"] for r in q_raw("SELECT name FROM sqlite_master WHERE type='table'")]:
            cols = {c["name"] for c in q_raw(f"PRAGMA table_info({t})")}
            if t == "dcim_mounts" and "org_id" in cols:
                _tables[t] = ("(asset_id IS NOT NULL AND asset_id IN (SELECT id FROM main.assets WHERE in_scope(org_id))"
                              " OR (asset_id IS NULL AND (org_id IS NULL OR in_scope(org_id))))")
            elif t == "dcim_cables":
                mv = ("(asset_id IS NOT NULL AND asset_id IN (SELECT id FROM main.assets WHERE in_scope(org_id))"
                      " OR (asset_id IS NULL AND (org_id IS NULL OR in_scope(org_id))))")
                _tables[t] = (f"(a_mount IN (SELECT id FROM main.dcim_mounts WHERE {mv})"
                              f" AND b_mount IN (SELECT id FROM main.dcim_mounts WHERE {mv}))")
            elif t == "topo_links":
                _tables[t] = ("(a_asset IN (SELECT id FROM main.assets WHERE in_scope(org_id))"
                              " AND (b_asset IS NULL OR b_asset IN (SELECT id FROM main.assets WHERE in_scope(org_id))))")
            elif t in SHARED_FACILITY_TABLES and "org_id" in cols:
                # Shared facility (NULL) visible to all authenticated tenants; tenant-owned rows scoped.
                _tables[t] = "(org_id IS NULL OR in_scope(org_id))"
            elif t in ORG_TABLES and "org_id" in cols:
                # NULL org_id never tenant-visible (unassigned / legacy).
                _tables[t] = "in_scope(org_id)"
            elif t == "ip_addrs":
                _tables[t] = ("(subnet_id IN (SELECT id FROM main.subnets WHERE in_scope(org_id))"
                              " OR asset_id IN (SELECT id FROM main.assets WHERE in_scope(org_id)))")
            elif t == "mir_versions":
                _tables[t] = "mir_id IN (SELECT id FROM main.mirs WHERE in_scope(org_id))"
            elif t == "cloud_resources":
                _tables[t] = "account_id IN (SELECT id FROM main.cloud_accounts WHERE in_scope(org_id))"
            elif t == "cloud_costs":
                _tables[t] = "account_id IN (SELECT id FROM main.cloud_accounts WHERE in_scope(org_id))"
            elif t == "tasks":
                _tables[t] = "project_id IN (SELECT id FROM main.projects WHERE in_scope(org_id))"
            elif t == "raci":
                _tables[t] = "project_id IN (SELECT id FROM main.projects WHERE in_scope(org_id))"
            elif t == "time_entries":
                _tables[t] = "task_id IN (SELECT id FROM main.tasks WHERE project_id IN (SELECT id FROM main.projects WHERE in_scope(org_id)))"
            elif t == "sp_updates":
                _tables[t] = "incident_id IN (SELECT id FROM main.sp_incidents WHERE in_scope(org_id))"
            elif t == "backup_runs":
                _tables[t] = "job_id IN (SELECT id FROM main.backup_jobs WHERE in_scope(org_id))"
            elif t == "kb_versions":
                _tables[t] = "article_id IN (SELECT id FROM main.kb_articles WHERE in_scope(org_id))"
            elif t == "kb_links":
                _tables[t] = "article_id IN (SELECT id FROM main.kb_articles WHERE in_scope(org_id))"
            elif t == "kb_runs":
                _tables[t] = "article_id IN (SELECT id FROM main.kb_articles WHERE in_scope(org_id))"
            elif t == "oncall_overrides":
                _tables[t] = "schedule_id IN (SELECT id FROM main.oncall_schedules WHERE in_scope(org_id))"
            elif t == "page_log":
                _tables[t] = "page_id IN (SELECT id FROM main.pages WHERE in_scope(org_id))"
            elif t in ("flow_if", "flow_conv", "flow_ctr", "flow_ifnames"):
                # Flow data is owned through its exporter -> bound asset -> org. Unbound exporters: global admin only.
                _tables[t] = ("exporter IN (SELECT ip FROM main.flow_exporters WHERE asset_id IN"
                              " (SELECT id FROM main.assets WHERE in_scope(org_id)))")
            elif "asset_id" in cols:
                _tables[t] = "asset_id IN (SELECT id FROM main.assets WHERE in_scope(org_id))"
            elif "subnet_id" in cols:
                _tables[t] = "subnet_id IN (SELECT id FROM main.subnets WHERE in_scope(org_id))"
            elif "system_id" in cols and t.startswith(("conmon", "sprs", "grc")):
                _tables[t] = "system_id IN (SELECT id FROM main.grc_systems WHERE in_scope(org_id))"
    return _tables

KW = r"(?:WHERE|JOIN|ON|LEFT|INNER|ORDER|GROUP|LIMIT|USING|CROSS|NATURAL|UNION|WINDOW|HAVING|EXCEPT|INTERSECT|OUTER|SET|VALUES|FULL|RIGHT)\b"
def rewrite(sql, cond_for):
    def sub(m):
        t, alias = m.group(2), m.group(4)
        return f"{m.group(1)} (SELECT * FROM main.{t} WHERE {cond_for[t]}) AS {alias or t}"
    names = "|".join(map(re.escape, cond_for))
    return re.sub(rf"(?<![\w.])(FROM|JOIN)\s+({names})(?![\w(])(\s+(?:AS\s+)?(?!{KW})([A-Za-z_]\w*))?", sub, sql, flags=re.I)

def hook(sql, write=False):
    sc = current()
    if sc is None: return None  # platform admin or background (no request user)
    allowed = sc.get("allowed") or set()
    fn = lambda oid: 1 if oid is not None and oid in allowed else 0
    T = tables()
    head = sql.lstrip()[:7].upper()
    if not write:
        if not head.startswith(("SELECT", "WITH")): return None
        return rewrite(sql, T), fn
    m = re.match(r"\s*INSERT\s+(?:OR\s+\w+\s+)?INTO\s+(\w+)", sql, re.I)
    if m:
        # No first-membership auto-stamp. Caller must supply org_id explicitly.
        return sql, fn, None, None
    m = re.match(r"\s*(UPDATE|DELETE\s+FROM)\s+(\w+)\b(.*)$", sql, re.I | re.S)
    if m and m.group(2) in T and re.search(r"\bWHERE\b", m.group(3), re.I) and not re.search(r"\b(RETURNING|LIMIT|ORDER)\b", m.group(3), re.I):
        body = rewrite(sql, {k: v for k, v in T.items() if k != m.group(2)})
        return body + f" AND {T[m.group(2)]}", fn, None, None
    return rewrite(sql, T), fn, None, None

db.SCOPE_HOOK = hook

# ---------------- authorization helpers (routes) ----------------
def enrich_user(u):
    """Attach platform / tenant fields used by templates and require_* helpers."""
    if not u: return u
    u["is_platform_admin"] = bool(u.get("platform_admin"))
    # Legacy is_admin: only platform admins are globally privileged under tenancy v2.
    u["is_admin"] = u["is_platform_admin"]
    sc = scope_for_user(u["username"])
    u["tenant_scope"] = sc
    u["tenant_orgs"] = sorted(sc["allowed"]) if isinstance(sc, dict) else None
    return u

def require_platform(u):
    if not u.get("is_platform_admin"):
        raise HTTPException(403, "Platform admin only")

def admin_orgs(u):
    if u.get("is_platform_admin"):
        return {o["id"] for o in q_raw("SELECT id FROM orgs")}
    sc = scope_for_user(u["username"])
    if not isinstance(sc, dict): return set()
    return set(sc.get("admin_orgs") or [])

def role_in(u, oid, *roles):
    if u.get("is_platform_admin"): return True
    sc = scope_for_user(u["username"])
    if not isinstance(sc, dict) or sc.get("deny"): return False
    # Role on the assigned org, or inherited from an ancestor assignment.
    roles_map = sc.get("roles") or {}
    if oid in roles_map: return roles_map[oid] in roles
    # Child org: use nearest assigned ancestor's role.
    allo = {o["id"]: o["parent_id"] for o in q_raw("SELECT id, parent_id FROM orgs")}
    cur = oid
    seen = set()
    while cur and cur not in seen:
        seen.add(cur)
        if cur in roles_map: return roles_map[cur] in roles
        cur = allo.get(cur)
    return False

def can_write_tenant(u, oid):
    return role_in(u, oid, "tenant_admin", "isso", "operator")

def require_org_access(u, org_id, write=False):
    if org_id is None:
        if u.get("is_platform_admin"): return None
        raise HTTPException(403, "This record is not assigned to an organization, so only a global admin can change it. Ask an admin to assign it under Admin → Organizations.")
    oid = int(org_id)
    if u.get("is_platform_admin"): return oid
    sc = scope_for_user(u["username"])
    if not isinstance(sc, dict) or oid not in (sc.get("allowed") or set()):
        raise HTTPException(403, "You are not a member of the organization that owns this record. Ask an admin to add you under Admin → Organizations.")
    if write and not can_write_tenant(u, oid):
        raise HTTPException(403, "Read-only tenant role")
    return oid

def require_create_org(u, org_id):
    """Explicit create assignment — no first-membership fallback."""
    if org_id is None or org_id == "":
        raise HTTPException(400, "org_id is required for create")
    return require_org_access(u, org_id, write=True)

def view_orgs(u, org=0):
    """Read view for module pages/exports. None = global admin all-tenant view; else org-id set
    (tenant union, or a chosen filter). Tenant filter outside scope -> 403."""
    if u.get("is_platform_admin"):
        return None if not org else set(subtree([int(org)]))
    sc = scope_for_user(u["username"])
    if not isinstance(sc, dict) or sc.get("deny"): return set()
    allowed = set(sc.get("allowed") or ())
    if org:
        if int(org) not in allowed: raise HTTPException(403, "You are not a member of the organization that owns this record. Ask an admin to add you under Admin → Organizations.")
        return set(subtree([int(org)])) & allowed
    return allowed

def target_org(u, org_id):
    """Create target: tenant must name a writable org; global admin may omit (NULL = global-admin-only/legacy)."""
    if u.get("is_platform_admin"):
        return int(org_id) if str(org_id or "").strip().isdigit() else None
    return require_create_org(u, org_id)

def owned_write(u, org_id):
    """Authorize mutating an existing row owned by org_id. NULL-owned rows: global admin only (404 to tenants);
    rows outside a tenant's scope: 404 (no existence leak); readonly: 403."""
    if org_id is None:
        if not u.get("is_platform_admin"): raise HTTPException(404, "Not found")
        return None
    if not u.get("is_platform_admin"):
        sc = scope_for_user(u["username"])
        if not isinstance(sc, dict) or org_id not in (sc.get("allowed") or set()): raise HTTPException(404, "Not found")
    return require_org_access(u, org_id, write=True)

def writable_orgs(u):
    allo = q_raw("SELECT id, name FROM orgs ORDER BY name")
    if u.get("is_platform_admin"): return allo
    sc = scope_for_user(u["username"]); allowed = set(sc.get("allowed") or ()) if isinstance(sc, dict) else set()
    return [o for o in allo if o["id"] in allowed and can_write_tenant(u, o["id"])]

def object_or_404(row, msg="Not found"):
    if not row: raise HTTPException(404, msg)
    return row

def filter_job_targets(u, targets):
    """Drop out-of-scope asset ids from a scan target dict. Platform admin: unchanged."""
    if u.get("is_platform_admin") or not isinstance(targets, dict): return targets
    sc = scope_for_user(u["username"])
    if not isinstance(sc, dict): return {"assets": []}
    allowed = sc.get("allowed") or set()
    out = dict(targets)
    aids = out.get("assets") or out.get("asset_ids") or []
    if isinstance(aids, str):
        aids = [x for x in re.split(r"[\s,]+", aids) if x]
    keep = []
    for a in aids:
        try: i = int(a)
        except (TypeError, ValueError): continue
        row = q_raw("SELECT org_id FROM assets WHERE id=?", (i,))
        if row and row[0]["org_id"] in allowed: keep.append(i)
    if "assets" in out: out["assets"] = keep
    if "asset_ids" in out: out["asset_ids"] = keep
    # Tags/CIDR/site still unsafe (no org binding). Tenant-owned subnet ids are OK.
    for k in ("cidr", "range", "tags", "tag", "groups", "group", "site"):
        if k in out and not u.get("is_platform_admin"):
            out[k] = [] if isinstance(out[k], list) else ""
    for key in ("subnets", "subnet"):
        if key not in out or u.get("is_platform_admin"): continue
        raw = out[key]
        if isinstance(raw, str):
            raw = [x for x in re.split(r"[\s,]+", raw) if x]
        keep = []
        for s in raw or []:
            if s == "all": continue  # never expand "all" for tenants
            try: i = int(s)
            except (TypeError, ValueError): continue
            row = q_raw("SELECT org_id FROM subnets WHERE id=?", (i,))
            if row and row[0]["org_id"] in allowed: keep.append(i)
        out[key] = keep
    return out


def facility_create_org(u, org_id, shared=False):
    """DCIM/facility create: shared (NULL) is global-admin only; tenants must pass explicit org_id."""
    if shared:
        if not u.get("is_platform_admin"):
            raise HTTPException(403, "Only a global administrator can create shared facility objects")
        return None
    if u.get("is_platform_admin"):
        return int(org_id) if org_id not in (None, "") else None
    return require_create_org(u, org_id)

def can_mutate_facility_row(u, row):
    """Tenants cannot mutate shared (NULL org) facility structure; only their org-owned rows."""
    if u.get("is_platform_admin"): return True
    if not row: return False
    oid = row.get("org_id") if isinstance(row, dict) else None
    if oid is None: return False
    return can_write_tenant(u, oid)

# ---------------- org admin UI ----------------
@router.get("/orgs")
def orgs_page(request: Request, u=Depends(user)):
    adm = admin_orgs(u)
    if not adm and not u.get("is_platform_admin"): raise HTTPException(403, "Org admins only")
    glob = bool(u.get("is_platform_admin"))
    orgs = [o for o in q_raw("SELECT * FROM orgs ORDER BY parent_id, name") if o["id"] in adm or glob]
    mem = q_raw("SELECT * FROM org_members ORDER BY org_id, username")
    hooks = q_raw("SELECT id, org_id, url, events, active FROM webhooks ORDER BY id"); cl = q_raw("SELECT id, org_id, name, client_id, scopes, disabled FROM api_clients ORDER BY id")
    vis = lambda oid: glob or oid in adm
    return render(request, "orgs.html", u, orgs=orgs, mem=[m for m in mem if vis(m["org_id"])], hooks=[h for h in hooks if vis(h["org_id"])], clients=[c for c in cl if vis(c["org_id"])],
                  assets=q("SELECT id, name, org_id FROM assets ORDER BY name LIMIT 500"), SCOPES=SCOPES, glob=glob, msg=request.query_params.get("msg", ""),
                  deliveries=[d for d in q_raw("SELECT d.*, w.org_id FROM webhook_deliveries d JOIN webhooks w ON w.id=d.hook_id ORDER BY d.id DESC LIMIT 30") if vis(d["org_id"])],
                  new_secret=request.session.pop("new_secret", None), TENANT_ROLES=TENANT_ROLES,
                  orgname={o["id"]: o["name"] for o in orgs},
                  all_users=q_raw("SELECT username, name FROM users ORDER BY username LIMIT 500") if glob else [])

def _can(u, oid):
    if oid is None: return bool(u.get("is_platform_admin"))
    return int(oid) in admin_orgs(u)

@router.post("/orgs/new")
def org_new(u=Depends(user), name: str = Form(...), parent_id: str = Form("")):
    pid = int(parent_id) if parent_id else None
    if not _can(u, pid): raise HTTPException(403, "You can only create orgs under an org you administer")
    if not name.strip(): return go("/orgs", "Name required")
    if q_raw("SELECT 1 FROM orgs WHERE name=?", (name.strip(),)): raise HTTPException(409, "An org with that name already exists")
    ex("INSERT INTO orgs(name, parent_id, ts) VALUES(?,?,?)", (name.strip(), pid, now())); audit(u, f"org created: {name} (parent {pid})"); return go("/orgs", "Org created")

@router.post("/orgs/{oid}/require_mfa")
def org_require_mfa(oid: int, u=Depends(user), require_mfa: str = Form("0")):
    """Tenant admin / platform admin opt-in. Default stays off; does not enroll existing users."""
    if not _can(u, oid):
        raise HTTPException(403, "Only a tenant administrator of this org can change MFA policy")
    flag = 1 if str(require_mfa) in ("1", "on", "true") else 0
    # Ensure column exists (migrate is idempotent; default 0)
    try:
        from . import mfa as _mfa
        _mfa.migrate()
    except Exception:
        pass
    ex("UPDATE orgs SET require_mfa=? WHERE id=?", (flag, oid))
    audit(u, f"org {oid}: require_mfa={'on' if flag else 'off'}")
    msg = ("MFA is now required for members of this organization. Existing accounts are not changed; they must enroll on next use."
           if flag else "MFA is no longer required for this organization. Members who already enrolled keep their authenticator.")
    return go("/orgs", msg)

@router.post("/orgs/{oid}/member")
def org_member(oid: int, u=Depends(user), username: str = Form(...), role: str = Form("operator"), remove: str = Form("")):
    if not _can(u, oid): raise HTTPException(403, "Cannot change memberships outside your tenant-admin orgs")
    if not u.get("is_platform_admin") and int(oid) not in admin_orgs(u):
        raise HTTPException(403, "Tenant admins cannot change other tenants' memberships")
    tgt = q_raw("SELECT groups, COALESCE(platform_admin,0) pa FROM users WHERE username=?", (username,))
    if not tgt: return go("/orgs", "No such user")
    if tgt[0]["pa"] and not u.get("is_platform_admin"):
        raise HTTPException(403, "Only a global administrator can change a global administrator's memberships")
    # Tenant admins cannot smuggle global privilege via role names or group edits here.
    if (role or "").strip().lower() in ("admin", "platform_admin", "global_admin", "global"):
        if not u.get("is_platform_admin"):
            raise HTTPException(403, "Tenant admins cannot grant global administrator")
    if remove: ex("DELETE FROM org_members WHERE username=? AND org_id=?", (username, oid))
    else:
        r = norm_role(role)
        if r not in TENANT_ROLES: return go("/orgs", f"Role must be one of {', '.join(TENANT_ROLES)}")
        if r == "tenant_admin" and not (u.get("is_platform_admin") or role_in(u, oid, "tenant_admin")):
            raise HTTPException(403, "Only tenant_admin or global administrator can grant tenant_admin")
        ex("INSERT INTO org_members(username, org_id, role) VALUES(?,?,?) ON CONFLICT(username, org_id) DO UPDATE SET role=excluded.role", (username, oid, r))
    audit(u, f"org {oid}: {'removed' if remove else 'set'} {username} {role}"); return go("/orgs", "Membership saved")

@router.post("/orgs/{oid}/user")
def org_user(oid: int, u=Depends(user), username: str = Form(...), password: str = Form(...), name: str = Form(""), email: str = Form(""), groups: str = Form(""), role: str = Form("operator")):
    if not _can(u, oid): raise HTTPException(403, "Cannot create users outside your tenant-admin orgs")
    if not u.get("is_platform_admin") and int(oid) not in admin_orgs(u):
        raise HTTPException(403, "Tenant admins cannot manage other tenants")
    gl = parse_groups(groups)
    if has_exact_group(groups, "Admin") or (role or "").strip().lower() in ("admin", "platform_admin", "global_admin", "global"):
        raise HTTPException(403, "Tenant admins cannot grant global administrator or the Admin group")
    from .. import security as sec
    err = sec.validate_new_password(password)
    if err: return go("/orgs", err)
    if q_raw("SELECT 1 FROM users WHERE username=?", (username,)): return go("/orgs", "Username exists")
    r = norm_role(role)
    if r not in TENANT_ROLES: r = "operator"
    ex("INSERT INTO users(username, pw_hash, name, email, groups, platform_admin) VALUES(?,?,?,?,?,0)", (username.strip(), hashpw(password), name, email, ",".join(gl)))
    ex("INSERT INTO org_members(username, org_id, role) VALUES(?,?,?)", (username.strip(), oid, r)); audit(u, f"org {oid}: created user {username} role={r}")
    return go("/orgs", f"User {username} created in org")

@router.post("/orgs/{oid}/assets")
def org_assets(oid: int, request: Request, u=Depends(user)):
    """Assign assets to an org. Platform admin only — avoids silent remapping by tenant admins."""
    require_platform(u)
    if not _can(u, oid): raise HTTPException(403)
    import anyio
    form = anyio.from_thread.run(request.form); ids = [int(x) for x in form.getlist("asset")]
    n = 0
    for i in ids:
        if q_raw("SELECT 1 FROM assets WHERE id=?", (i,)): 
            with db.conn() as c: c.execute("UPDATE assets SET org_id=? WHERE id=?", (oid, i)); n += 1
    audit(u, f"org {oid}: assigned {n} assets (platform)"); return go("/orgs", f"{n} asset(s) moved")

@router.post("/orgs/clients/new")
def client_new(request: Request, u=Depends(user), org_id: str = Form(...), name: str = Form(...), scopes: str = Form(""), scopes_all: str = Form("")):
    oid = require_org_access(u, org_id, write=True)
    if not _can(u, oid): raise HTTPException(403)
    sc = sorted({s for s in re.split(r"[\s,]+", scopes + " " + scopes_all) if s in SCOPES})
    if not sc: return go("/orgs", "Pick at least one scope")
    cid, sec = "mmit_" + secrets.token_hex(8), secrets.token_urlsafe(32)
    ex("INSERT INTO api_clients(org_id, name, client_id, secret_hash, scopes, created_by, ts) VALUES(?,?,?,?,?,?,?)", (oid, name, cid, hashpw(sec), " ".join(sc), u["username"], now()))
    audit(u, f"API client {cid} created (org {oid}, scopes {' '.join(sc)})")
    request.session["new_secret"] = {"what": f"API client {cid}", "id": cid, "secret": sec}; return go("/orgs", "Client created: copy the secret now, it is shown once")

@router.post("/orgs/clients/{cid}/disable")
def client_disable(cid: int, u=Depends(user)):
    c = q_raw("SELECT * FROM api_clients WHERE id=?", (cid,))
    if not c or not _can(u, c[0]["org_id"]): raise HTTPException(403)
    ex("UPDATE api_clients SET disabled=1 WHERE id=?", (cid,)); ex("DELETE FROM api_tokens WHERE client_id=?", (c[0]["client_id"],)); audit(u, f"API client {c[0]['client_id']} disabled")
    return go("/orgs", "Client disabled; its tokens are revoked")

@router.post("/orgs/platform-admin")
def platform_admin_set(u=Depends(user), username: str = Form(...), enable: str = Form("1")):
    require_platform(u)
    tgt = q_raw("SELECT username FROM users WHERE username=?", (username.strip(),))
    if not tgt: return go("/orgs", "No such user")
    val = 1 if enable not in ("0", "false", "off") else 0
    if val == 0 and username.strip() == u["username"]:
        return go("/orgs", "Refusing to drop your own global administrator flag")
    with db.conn() as c: c.execute("UPDATE users SET platform_admin=? WHERE username=?", (val, username.strip()))
    audit(u, f"platform_admin {'set' if val else 'cleared'} for {username.strip()}")
    return go("/orgs", "Global administrator (platform_admin) updated")

# ---------------- OAuth2 + API ----------------
@router.post("/oauth/token")
async def token(request: Request):
    form = await request.form(); cid, sec = form.get("client_id"), form.get("client_secret")
    a = request.headers.get("authorization", "")
    if a.lower().startswith("basic "):
        try: cid, sec = base64.b64decode(a[6:]).decode().split(":", 1)
        except Exception: pass
    err = lambda e, code=400: JSONResponse({"error": e}, code, headers={"Cache-Control": "no-store"})
    if form.get("grant_type") != "client_credentials": return err("unsupported_grant_type")
    c = q_raw("SELECT * FROM api_clients WHERE client_id=? AND disabled=0", (cid or "",))
    if not c or not db.checkpw(sec or "", c[0]["secret_hash"]): return err("invalid_client", 401)
    if c[0]["org_id"] is None: return err("invalid_client", 401)  # platform-wide API clients not issued in v2
    have = c[0]["scopes"].split(); want = (form.get("scope") or "").split() or have
    if set(want) - set(have): return err("invalid_scope")
    tok = secrets.token_urlsafe(32)
    with db.conn() as k:
        k.execute("DELETE FROM api_tokens WHERE exp<?", (time.time(),))
        k.execute("INSERT INTO api_tokens VALUES(?,?,?,?,?)", (hashlib.sha256(tok.encode()).hexdigest(), cid, c[0]["org_id"], " ".join(want), time.time() + 3600))
    return JSONResponse({"access_token": tok, "token_type": "Bearer", "expires_in": 3600, "scope": " ".join(want)}, headers={"Cache-Control": "no-store"})

def api_auth(request: Request, scope: str):
    a = request.headers.get("authorization", "")
    if not a.lower().startswith("bearer "): raise HTTPException(401, "Bearer token required", headers={"WWW-Authenticate": "Bearer"})
    t = q_raw("SELECT * FROM api_tokens WHERE token_hash=? AND exp>?", (hashlib.sha256(a[7:].strip().encode()).hexdigest(), time.time()))
    if not t: raise HTTPException(401, "Invalid or expired token", headers={"WWW-Authenticate": 'Bearer error="invalid_token"'})
    if scope not in t[0]["scopes"].split(): raise HTTPException(403, f"Token lacks scope {scope}", headers={"WWW-Authenticate": f'Bearer error="insufficient_scope" scope="{scope}"'})
    oid = t[0]["org_id"]
    if oid is None: raise HTTPException(401, "Token has no org scope")
    request.scope.setdefault("state", {})["api_scope"] = {"allowed": subtree([oid]), "roles": {}, "admin_orgs": set(), "deny": False}
    return t[0]

@router.get("/api/v1/assets")
def api_assets(request: Request):
    api_auth(request, "assets:read")
    return {"items": q("SELECT id, name, type, vendor, model, os_version, ip, site, status, last_seen, org_id FROM assets ORDER BY id")}
@router.get("/api/v1/findings")
def api_findings(request: Request, status: str = ""):
    api_auth(request, "findings:read")
    sql = "SELECT f.id, f.asset_id, a.name asset, f.title, f.severity, f.status, f.first_seen, f.disposition FROM findings f JOIN assets a ON a.id=f.asset_id"
    return {"items": q(sql + (" WHERE f.status=?" if status else "") + " ORDER BY f.id", (status,) if status else ())}
@router.get("/api/v1/systems")
def api_systems(request: Request):
    api_auth(request, "grc:read"); return {"items": q("SELECT id, name, kind, baseline, impact_c, impact_i, impact_a, emass_id, org_id FROM grc_systems ORDER BY id")}
@router.get("/api/v1/systems/{sid}/poam")
def api_poam(sid: int, request: Request):
    api_auth(request, "grc:read")
    if not q("SELECT 1 FROM grc_systems WHERE id=?", (sid,), one=True): raise HTTPException(404)
    from . import grc; return grc.oscal_poam(sid)
@router.get("/api/v1/esign/verify")
def api_esign(request: Request):
    api_auth(request, "esign:read"); from . import approvals; return approvals.verify()

def openapi():
    def op(summary, scope, params=None):
        return {"get": {"summary": summary, "security": [{"oauth2": [scope]}], "parameters": params or [],
                        "responses": {"200": {"description": "OK", "content": {"application/json": {"schema": {"type": "object"}}}}, "401": {"description": "Missing/invalid token"}, "403": {"description": "Insufficient scope"}}}}
    return {"openapi": "3.1.0", "info": {"title": "MMIT API", "version": "1.1.0", "description": "Read API. Tokens are scoped to the API client's org subtree. Platform-wide clients are not issued. Webhooks: POST JSON with header X-MMIT-Signature: t=<unix>,v1=<hex HMAC-SHA256(secret, '<t>.<body>')>."},
            "servers": [{"url": "/"}],
            "components": {"securitySchemes": {"oauth2": {"type": "oauth2", "flows": {"clientCredentials": {"tokenUrl": "/oauth/token", "scopes": SCOPES}}}}},
            "paths": {"/api/v1/assets": op("List assets", "assets:read"),
                      "/api/v1/findings": op("List findings", "findings:read", [{"name": "status", "in": "query", "schema": {"type": "string"}}]),
                      "/api/v1/systems": op("List RMF systems", "grc:read"),
                      "/api/v1/systems/{sid}/poam": op("OSCAL POA&M for a system", "grc:read", [{"name": "sid", "in": "path", "required": True, "schema": {"type": "integer"}}]),
                      "/api/v1/esign/verify": op("Verify the e-signature chain", "esign:read"),
                      "/oauth/token": {"post": {"summary": "OAuth2 client-credentials token", "requestBody": {"content": {"application/x-www-form-urlencoded": {"schema": {"type": "object",
                          "properties": {"grant_type": {"const": "client_credentials"}, "client_id": {"type": "string"}, "client_secret": {"type": "string"}, "scope": {"type": "string"}}, "required": ["grant_type"]}}}},
                          "responses": {"200": {"description": "Token"}, "400": {"description": "Bad grant/scope"}, "401": {"description": "Bad client"}}}}, **EXTRA_PATHS}}
@router.get("/api/v1/openapi.json")
def openapi_route(): return openapi()
@router.get("/apidocs", response_class=HTMLResponse)
def docs(request: Request, u=Depends(user)): return render(request, "api_docs.html", u, spec=openapi())

# ---------------- webhooks ----------------
def sign_body(secret, body, t=None):
    t = t or int(time.time()); return f"t={t},v1=" + hmac.new(secret.encode(), f"{t}.".encode() + body, hashlib.sha256).hexdigest()

def _deliver(hook, event, body):
    secret = cloud.dec(hook["secret_enc"])["s"]; did = ex("INSERT INTO webhook_deliveries(hook_id, event, ts, status, attempts, body) VALUES(?,?,?,?,0,?)", (hook["id"], event, now(), "pending", body.decode()[:4000]))
    code = None
    for i in range(3):
        try:
            r = httpx.post(hook["url"], content=body, timeout=10, headers={"Content-Type": "application/json", "X-MMIT-Event": event, "X-MMIT-Delivery": str(did), "X-MMIT-Signature": sign_body(secret, body)})
            code = r.status_code
            if r.status_code < 300: break
        except Exception: code = 0
        time.sleep(2 ** i)
    with db.conn() as k: k.execute("UPDATE webhook_deliveries SET status=?, code=?, attempts=? WHERE id=?", ("ok" if code and code < 300 else "failed", code, i + 1, did))

def emit(event, data, org_id=None, sync=False):
    """Deliver to active webhooks. Org filter: hook receives events for its org subtree.

    org_id is coerced to int so client/API/string Form values cannot bypass subtree
    membership via type mismatch. sync=True runs delivery inline (tests/ops).
    """
    if org_id is None:
        # Fail closed: never guess "first allowed org" for multi-tenant users (would route B's
        # event to A's hook). Ambiguous -> None -> only platform-owned (org NULL) hooks.
        from .. import alerts as _al
        org_id = _al.owner_org(None)
    if org_id is not None:
        org_id = int(org_id)
    for h in q_raw("SELECT * FROM webhooks WHERE active=1"):
        if h["events"] not in ("*", "") and not any(event == e or (e.endswith("*") and event.startswith(e[:-1])) for e in h["events"].split(",")): continue
        hid_org = int(h["org_id"]) if h["org_id"] is not None else None
        if hid_org is not None and (org_id is None or org_id not in subtree([hid_org])): continue
        body = json.dumps({"event": event, "ts": dt.datetime.now(dt.timezone.utc).isoformat(), "org_id": org_id, "data": data}, default=str).encode()
        (lambda: _deliver(h, event, body))() if sync else threading.Thread(target=_deliver, args=(h, event, body), daemon=True).start()

@router.post("/orgs/webhooks/new")
def hook_new(request: Request, u=Depends(user), org_id: str = Form(...), url: str = Form(...), events: str = Form("*")):
    oid = require_org_access(u, org_id, write=True)
    if not _can(u, oid): raise HTTPException(403)
    if not re.match(r"^https?://", url): return go("/orgs", "URL must be http(s)")
    sec = "whsec_" + secrets.token_urlsafe(24)
    hid = ex("INSERT INTO webhooks(org_id, url, secret_enc, events, created_by, ts) VALUES(?,?,?,?,?,?)", (oid, url.strip(), cloud.enc({"s": sec}), events.strip() or "*", u["username"], now()))
    audit(u, f"webhook {hid} created -> {url} ({events})"); request.session["new_secret"] = {"what": f"webhook #{hid} signing secret", "id": str(hid), "secret": sec}
    return go("/orgs", "Webhook created: copy the signing secret now, it is shown once")

@router.post("/orgs/webhooks/{hid}/test")
def hook_test(hid: int, u=Depends(user), org_id: str = Form(""), event: str = Form("ping")):
    """Ping the webhook, or emit a scoped event through the server (same DB writer as production).

    Optional org_id+event (non-ping) runs emit(..., sync=True) so subtree filtering is
    exercised in-process of the app — avoids e2e client dual-writer flakiness.
    """
    h = q_raw("SELECT * FROM webhooks WHERE id=?", (hid,))
    if not h or not _can(u, h[0]["org_id"]): raise HTTPException(403)
    ev = (event or "ping").strip() or "ping"
    if ev == "ping" and not (org_id or "").strip():
        body = json.dumps({"event": "ping", "ts": dt.datetime.now(dt.timezone.utc).isoformat(), "data": {"hook": hid}}).encode(); _deliver(h[0], "ping", body)
        return go("/orgs", "Test delivered (see log)")
    # Scoped emit: caller must be allowed to reference org_id (read is enough for a test probe)
    oid = require_org_access(u, org_id, write=False)
    emit(ev, {"hook": hid, "test": True}, org_id=oid, sync=True)
    return go("/orgs", f"Emit {ev} for org {oid} delivered (see log)")

@router.post("/orgs/webhooks/{hid}/delete")
def hook_del(hid: int, u=Depends(user)):
    h = q_raw("SELECT * FROM webhooks WHERE id=?", (hid,))
    if not h or not _can(u, h[0]["org_id"]): raise HTTPException(403)
    ex("UPDATE webhooks SET active=0 WHERE id=?", (hid,)); audit(u, f"webhook {hid} disabled"); return go("/orgs", "Webhook disabled")

from .. import alerts as _alerts
_orig_fire = _alerts.fire
def _fire(kind, severity, message, org_id=None, **kw):
    oid = _orig_fire(kind, severity, message, org_id=org_id, **kw)
    try: emit("alert." + kind, {"severity": severity, "message": message}, org_id=oid)
    except Exception: pass
    return oid
_alerts.fire = _fire
def ensure_default_org():
    """Single-team installs: nobody set up organizations, so every asset/ticket/change was org-less, which the tenancy
    model treats as global-admin-only -> regular engineers hit 'Not found'. Give the install one organization, move the
    org-less operational records into it and make every staff user a member. Runs only while the install has no orgs or
    just the one it created (adding a second org switches this off, so multi-tenant installs are never touched).
    Set setting single_team_auto=0 to opt out."""
    if os.environ.get("MMIT_E2E"): return None   # e2e suites model multi-tenant scoping explicitly
    st = {r["k"]: r["v"] for r in q_raw("SELECT k, v FROM settings WHERE k IN ('single_team_auto','default_org_id','org_name','company_name')")}
    if st.get("single_team_auto") == "0": return None
    orgs = q_raw("SELECT id FROM orgs")
    did = int(st["default_org_id"]) if str(st.get("default_org_id") or "").isdigit() else None
    if not orgs:
        name = (st.get("org_name") or st.get("company_name") or "My Organization").strip()[:80] or "My Organization"
        with db.conn() as c:
            did = c.execute("INSERT INTO orgs(name, parent_id, ts) VALUES(?,?,datetime('now','localtime'))", (name, None)).lastrowid
            c.execute("INSERT INTO settings(k,v) VALUES('default_org_id',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (str(did),))
    elif not (len(orgs) == 1 and did == orgs[0]["id"]):
        return None
    with db.conn() as c:
        for t in ORG_TABLES:
            try: c.execute(f"UPDATE {t} SET org_id=? WHERE org_id IS NULL", (did,))
            except Exception: pass
        for u in c.execute("SELECT username, groups FROM users WHERE COALESCE(platform_admin,0)=0 AND COALESCE(active,1)=1").fetchall():
            gl = [g.strip() for g in (u["groups"] or "").split(",") if g.strip()]
            if gl and "Customer" not in gl:
                c.execute("INSERT OR IGNORE INTO org_members(username, org_id, role) VALUES(?,?,'operator')", (u["username"], did))
    return did

def tick():
    ensure_default_org()
JINJA = {}
