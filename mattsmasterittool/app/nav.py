"""Left menu: one definition, role-aware.

Each item is (href, label, groups):
- groups: None = every signed-in user; a tuple = the user needs one of these groups (global administrators see everything);
  "platform" = global administrators only; "tenant_admin" = global administrators or a tenant admin.
Expanding a section shows every item the user may open in one alphabetical list (no nested "More" expander, 0.31.0).
The groups mirror each page's own require() check. tests/e2e_nav_roles.py fails when a visible link would 403 or a
hidden one would open, so the menu and the pages cannot drift apart. Labels match the page title (h1)."""

HD = ("Help Desk",)
NAV = [
    ("Service Desk", "itsm", [
        ("/tickets", "Tickets", None),
        ("/changes", "Changes", None),
        ("/calendar", "Change calendar", None),
        ("/catalog", "Service catalog", None),
        ("/kb", "Knowledge base", None),
        ("/mir", "Major incidents", ("ISSO", "Server", "Network", "Help Desk")),
        ("/oncall", "On-call", None),
        ("/projects", "Projects", None),
        ("/statuspage", "Status page", ("Help Desk", "Server", "Network", "ISSO")),
    ]),
    ("Assets & Network", "assets", [
        ("/assets", "CMDB", None),
        ("/cmdb/sync", "CMDB Sync", "platform"),
        ("/netcfg", "Config backups", None),
        ("/netcfg/exports", "Config backup export", "platform"),
        ("/assets/lifecycle/eol", "Lifecycle / EOL", ("Network", "ISSO", "Server", "Finance")),
        ("/assets/lifecycle/edge", "Edge devices past end of support", ("Network", "ISSO", "Server", "Finance", "Auditor", "PM")),
        ("/ipam", "IPAM", None),
        ("/certs", "Certificates", None),
        ("/certauto", "Certificate Automation", ("Network", "Server", "ISSO", "Auditor")),
        ("/topology", "Topology map", ("Network", "Server", "ISSO")),
        ("/circuits", "Circuits", None),
        ("/dcim", "Data center (DCIM)", ("Network", "Server", "ISSO", "Help Desk")),
        ("/dcim/library", "DCIM model library", ("Network", "Server", "ISSO", "Help Desk")),
        ("/dcim/pdus", "PDU power", ("Network", "Server", "ISSO", "Help Desk")),
        ("/ipam/dhcp", "DHCP", ("Network", "Server", "ISSO", "Help Desk", "Auditor")),
        ("/ipam/dns", "DNS audit", ("Network", "Server", "ISSO", "Help Desk", "Auditor")),
        ("/ipsec", "IPsec tunnels", None),
        ("/flows", "NetFlow / sFlow", ("Network", "Server", "ISSO")),
        ("/ports", "Switch ports", None),
        ("/software", "Software inventory", None),
    ]),
    ("Monitoring", "mon", [
        ("/monitoring", "Monitoring", None),
        ("/backups", "Backup jobs", ("Server", "Network", "ISSO")),
        ("/logs", "Logs / SIEM", None),
    ]),
    ("Security & Compliance", "sec", [
        ("/compliance", "Compliance", None),
        ("/findings", "Findings", None),
        ("/scans", "Scans", None),
        ("/vulns", "CVEs", None),
        ("/vuln-due", "Vulnerability due dates", ("Network", "Server", "ISSO", "Auditor", "PM", "Finance", "Help Desk")),
        ("/isso", "ISSO remediation", ("ISSO", "Server", "Network")),
        ("/checklists/attestations", "CIS attestations", None),
        ("/checklists/manual", "CIS manual checks", ("ISSO", "Network", "Server", "Auditor", "PM")),
        ("/poam", "POA&M tracker", ("ISSO", "Network", "Server", "Finance")),
        ("/fwrules", "Firewall rule analyzer", None),
        ("/approvals", "Approvals & e-sign", ("ISSO", "Auditor", "Network", "Server")),
        ("/conmon", "ConMon & SPRS", ("ISSO", "Auditor")),
        ("/library", "Control libraries", None),
        ("/vulnscan", "Credentialed scan", ("Server", "ISSO")),
        ("/vault", "Credential vault", ("ISSO", "Server", "Network")),
        ("/fim", "File integrity", ("ISSO", "Server", "Auditor")),
        ("/frameworks", "Framework rollups", None),
        ("/scans/imports", "Nessus / CKL import", None),
        ("/pam", "Privileged access", ("Network", "Server", "ISSO")),
        ("/grc", "RMF / SSP & POA&M", ("ISSO", "Auditor")),
        ("/audit", "Audit log", ("ISSO", "Auditor")),
        ("/evidence-package", "Audit evidence package", ("ISSO", "Auditor")),
    ]),
    ("Operations", "ops", [
        ("/jobs", "Automation (Ansible)", None),
        ("/contacts", "Contact directory", None),
        ("/contacts/update", "Update our contacts", None),
        ("/vendors", "Vendors & cases", None),
        ("/cloud", "Cloud & FinOps", None),
        ("/finance", "Finance", None),
        ("/assets/lifecycle/property", "Property register", ("Finance", "Admin", "PM", "Auditor", "Network", "Server", "ISSO")),
        ("/finance/tbm", "Cost showback (TBM)", ("Finance", "Admin", "PM", "Auditor", "Network", "Server", "ISSO")),
        ("/netpatch", "Network patching", ("Network", "ISSO", "Server", "Auditor", "PM")),
        ("/patching", "Server patching", ("Server", "ISSO", "Network", "Auditor", "PM")),
        ("/licenses", "License compliance", ("Finance", "Server", "Auditor", "ISSO", "PM")),
        ("/sbom", "SBOM & vendor risk", ("Server", "ISSO", "Finance", "Auditor", "PM")),
    ]),
    ("Reports", "rep", [
        ("/reports", "Reports", None),
        ("/reports/customer", "Customer report", "tenant_admin"),
        ("/posture/cve", "CVE posture", ("Network", "ISSO", "Server", "Finance", "Auditor")),
    ]),
    ("Admin", "admin", [
        ("/setup/checklist", "First-run checklist", "platform"),
        ("/setup/customer", "Customer setup", "platform"),
        ("/settings", "Settings", "platform"),
        ("/orgs", "Customers & API", "platform"),
        ("/auditors", "Auditor accounts", "tenant_admin"),
        ("/health", "System health", None),
        ("/settings/backup", "Backup & HA", "platform"),
        ("/settings/time", "Time / NTP", "platform"),
        ("/settings/sso", "SSO / SCIM / CAC", "platform"),
        ("/setup/assign", "Assign existing records", "platform"),
        ("/apidocs", "API docs", "platform"),
        ("/diagnostics", "Diagnostics", "platform"),
        ("/about", "About", None),
        ("/legal", "Legal", None),
    ]),
]

# People whose only role is Customer (requesters at a customer) get a short, request-focused menu.
# The other pages keep their own permission checks; this only removes clutter.
CUSTOMER_MENU = {"/tickets", "/catalog", "/kb", "/changes", "/calendar", "/statuspage", "/contacts", "/contacts/update", "/reports/customer", "/health", "/about", "/legal"}

# Server-side allow-list for customer accounts (users whose only role is Customer).
# Everything else is IT-staff only and answers with the friendly 403, whatever the method.
CUSTOMER_ALLOW = ("/", "/search", "/tickets", "/catalog", "/kb", "/changes", "/calendar", "/statuspage", "/contacts",
                  "/health", "/about", "/legal", "/logout", "/login", "/theme", "/settings/mfa", "/me/timezone", "/status", "/status.json", "/page", "/contacts.csv")
CUSTOMER_TENANT_ADMIN_ALLOW = ("/reports/customer", "/orgs")

# Roles that make someone IT staff. Anyone without one of these (Customer only, no role at all, or only
# unknown/retired role names) is a portal user: customer pages only, enforced server-side in tenancy.enforce_module_locks.
STAFF_ROLES = frozenset({"Admin", "Network", "Server", "ISSO", "Help Desk", "Finance", "PM", "Auditor"})

def _groups(u):
    if u.get("group_list") is not None: return list(u.get("group_list") or [])
    from .db import canon_groups
    return canon_groups(u.get("groups") or "")

def is_customer_only(u):
    """True for portal users: not a global admin and no IT-staff role (Customer only, no role, or unknown roles)."""
    return bool(u) and not u.get("is_platform_admin") and not u.get("platform_admin") and not (set(_groups(u)) & STAFF_ROLES)

def has_no_role(u):
    """Portal user who was never given any role (not even Customer) — shown a 'ask an admin for a role' hint."""
    return is_customer_only(u) and not _groups(u)

CUSTOMER_DENY = ("/changes/new", "/changes/bulk")  # staff-only pages under an allowed prefix

def customer_may_open(u, path):
    if any(path == p or path.startswith(p + "/") for p in CUSTOMER_DENY): return False
    def hit(prefixes): return any(path == p or (p != "/" and path.startswith(p.rstrip("/") + "/")) for p in prefixes)
    if hit(CUSTOMER_ALLOW): return True
    return hit(CUSTOMER_TENANT_ADMIN_ALLOW) and _tenant_admin(u)

def can_see(u, groups):
    if not u: return False
    if u.get("is_platform_admin") or u.get("is_admin"): return True
    if groups is None: return True
    if groups == "platform": return False
    if groups == "tenant_admin": return bool(u.get("tenant_admin_orgs") or u.get("is_tenant_admin"))
    return bool(set(groups) & set(u.get("group_list") or []))

def _tenant_admin(u):
    if u.get("is_platform_admin"): return True
    if "is_tenant_admin" in u or "tenant_admin_orgs" in u: return bool(u.get("is_tenant_admin") or u.get("tenant_admin_orgs"))
    try:
        from .p4 import tenancy
        sc = tenancy.scope_for_user(u["username"]); return bool(sc and sc.get("admin_orgs"))
    except Exception: return False

def menu_for(u, path="/"):
    """-> dict(sections=[{name, key, links:[(href,label)], open}], active=(href,label,section) or None).
    Every visible item of a section sits in one list, alphabetized by label (case-insensitive); section order is fixed."""
    if not u: return {"sections": [], "active": None}
    uu = dict(u)
    if any(g == "tenant_admin" for _s, _k, it in NAV for _h, _l, g in it): uu["is_tenant_admin"] = _tenant_admin(u)
    best = None
    secs = []
    if path.startswith("/change/"): path = "/changes/" + path[len("/change/"):]   # change catalog / policy / metrics sit under Changes
    cust = is_customer_only(uu)
    for name, key, items in NAV:
        vis = [(h, l) for h, l, g in items if can_see(uu, g) and (not cust or h in CUSTOMER_MENU)]
        if not vis: continue
        for h, l in vis:
            if (path == h or path.startswith(h.rstrip("/") + "/")) and (best is None or len(h) > len(best[0])): best = (h, l, name)
        secs.append({"name": name, "key": key, "links": sorted(vis, key=lambda x: x[1].lower())})
    for s in secs: s["open"] = bool(best and best[2] == s["name"])
    return {"sections": secs, "active": best}

def all_items():
    """(href, label, groups, section) for every menu item."""
    return [(h, l, g, name) for name, _k, items in NAV for h, l, g in items]

# Extra pages linked from inside other pages (not in the menu) with their own role checks.
EXTRA = {"/netcfg/destinations": ("Network", "ISSO"), "/mir/settings": "platform", "/approvals/verify": ("ISSO", "Auditor")}

def can_open(u, href):
    """Template helper: hide in-page links the user would only get a 403 from."""
    if is_customer_only(u) and not customer_may_open(u, href): return False
    g = EXTRA.get(href, None) if href in EXTRA else next((g for h, _l, g, _s in all_items() if h == href), None)
    return can_see(dict(u or {}, is_tenant_admin=_tenant_admin(u)) if g == "tenant_admin" and u else u, g)
