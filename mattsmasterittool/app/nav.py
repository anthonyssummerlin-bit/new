"""Left menu: one definition, role-aware.

Each item is (href, label, groups):
- groups: None = every signed-in user; a tuple = the user needs one of these groups (global administrators see everything);
  "platform" = global administrators only; "tenant_admin" = global administrators or a tenant admin.
Expanding a section shows every item the user may open, grouped under optional sub-headings (SUBS) and alphabetical
inside each block (no nested "More" expander). Home + six task groups since 0.36.0; every URL is unchanged.
The groups mirror each page's own require() check. tests/e2e_nav_roles.py fails when a visible link would 403 or a
hidden one would open, so the menu and the pages cannot drift apart. Labels match the page title (h1)."""

HD = ("Help Desk",)
# Home + six task groups (0.36.0 information architecture). Sections are ordered by task and frequency; inside a
# section, items sit under optional sub-headings (SUBS) and are alphabetical (case-insensitive) inside each block.
NAV = [
    ("Service Desk", "itsm", [
        ("/calendar", "Change calendar", None),
        ("/changes", "Changes", None),
        ("/contacts", "Contact directory", None),
        ("/kb", "Knowledge base", None),
        ("/mir", "Major incidents", ("ISSO", "Server", "Network", "Help Desk")),
        ("/oncall", "On-call", None),
        ("/projects", "Projects", None),
        ("/catalog", "Service catalog", None),
        ("/statuspage", "Status page", ("Help Desk", "Server", "Network", "ISSO")),
        ("/tickets", "Tickets", None),
        ("/contacts/update", "Update our contacts", None),
        ("/vendors", "Vendors & cases", None),
    ]),
    ("Inventory", "assets", [
        ("/circuits", "Circuits", None),
        ("/cloud", "Cloud & FinOps", None),
        ("/assets", "CMDB", None),
        ("/cmdb/sync", "CMDB Sync", "platform"),
        ("/dcim", "Data center (DCIM)", ("Network", "Server", "ISSO", "Help Desk")),
        ("/dcim/library", "DCIM model library", ("Network", "Server", "ISSO", "Help Desk")),
        ("/ipam/dhcp", "DHCP", ("Network", "Server", "ISSO", "Help Desk", "Auditor")),
        ("/ipam/dns", "DNS audit", ("Network", "Server", "ISSO", "Help Desk", "Auditor")),
        ("/ipam", "IPAM", None),
        ("/ipsec", "IPsec tunnels", None),
        ("/dcim/pdus", "PDU power", ("Network", "Server", "ISSO", "Help Desk")),
        ("/assets/lifecycle/property", "Property register", ("Finance", "Admin", "PM", "Auditor", "Network", "Server", "ISSO")),
        ("/software", "Software inventory", None),
        ("/ports", "Switch ports", None),
        ("/topology", "Topology map", ("Network", "Server", "ISSO")),
    ]),
    ("Operate", "ops", [
        ("/jobs", "Automation (Ansible)", None),
        ("/backups", "Backup jobs", ("Server", "Network", "ISSO")),
        ("/certauto", "Certificate Automation", ("Network", "Server", "ISSO", "Auditor")),
        ("/certs", "Certificates", None),
        ("/netcfg/exports", "Config backup export", "platform"),
        ("/netcfg", "Config backups", None),
        ("/assets/lifecycle/edge", "Edge devices past end of support", ("Network", "ISSO", "Server", "Finance", "Auditor", "PM")),
        ("/licenses", "License compliance", ("Finance", "Server", "Auditor", "ISSO", "PM")),
        ("/assets/lifecycle/eol", "Lifecycle / EOL", ("Network", "ISSO", "Server", "Finance")),
        ("/logs", "Logs / SIEM", None),
        ("/monitoring", "Monitoring", None),
        ("/flows", "NetFlow / sFlow", ("Network", "Server", "ISSO")),
        ("/netpatch", "Network patching", ("Network", "ISSO", "Server", "Auditor", "PM")),
        ("/patching", "Server patching", ("Server", "ISSO", "Network", "Auditor", "PM")),
        ("/health", "System health", None),
    ]),
    ("Security & Compliance", "sec", [
        ("/approvals", "Approvals & e-sign", ("ISSO", "Auditor", "Network", "Server")),
        ("/evidence-package", "Audit evidence package", ("ISSO", "Auditor")),
        ("/audit", "Audit log", ("ISSO", "Auditor")),
        ("/checklists/attestations", "CIS attestations", None),
        ("/checklists/manual", "CIS manual checks", ("ISSO", "Network", "Server", "Auditor", "PM")),
        ("/compliance", "Compliance", None),
        ("/conmon", "ConMon & SPRS", ("ISSO", "Auditor")),
        ("/library", "Control libraries", None),
        ("/vault", "Credential vault", ("ISSO", "Server", "Network")),
        ("/vulnscan", "Credentialed scan", ("Server", "ISSO")),
        ("/posture/cve", "CVE posture", ("Network", "ISSO", "Server", "Finance", "Auditor")),
        ("/vulns", "CVEs", None),
        ("/fim", "File integrity", ("ISSO", "Server", "Auditor")),
        ("/findings", "Findings", None),
        ("/fwrules", "Firewall rule analyzer", None),
        ("/frameworks", "Framework rollups", None),
        ("/isso", "ISSO remediation", ("ISSO", "Server", "Network")),
        ("/scans/imports", "Nessus / CKL import", None),
        ("/poam", "POA&M tracker", ("ISSO", "Network", "Server", "Finance")),
        ("/pam", "Privileged access", ("Network", "Server", "ISSO")),
        ("/grc", "RMF / SSP & POA&M", ("ISSO", "Auditor")),
        ("/sbom", "SBOM & vendor risk", ("Server", "ISSO", "Finance", "Auditor", "PM")),
        ("/scans", "Scans", None),
        ("/vuln-due", "Vulnerability due dates", ("Network", "Server", "ISSO", "Auditor", "PM", "Finance", "Help Desk")),
    ]),
    ("Reports & Finance", "rep", [
        ("/finance/tbm", "Cost showback (TBM)", ("Finance", "Admin", "PM", "Auditor", "Network", "Server", "ISSO")),
        ("/reports/customer", "Customer report", "tenant_admin"),
        ("/finance", "Finance", None),
        ("/reports", "Reports", None),
    ]),
    ("Admin", "admin", [
        ("/about", "About", None),
        ("/apidocs", "API docs", "platform"),
        ("/setup/assign", "Assign existing records", "platform"),
        ("/auditors", "Auditor accounts", "tenant_admin"),
        ("/settings/backup", "Backup & HA", "platform"),
        ("/setup/customer", "Customer setup", "platform"),
        ("/orgs", "Customers & API", "platform"),
        ("/diagnostics", "Diagnostics", "platform"),
        ("/setup/checklist", "First-run checklist", "platform"),
        ("/legal", "Legal", None),
        ("/settings", "Settings", "platform"),
        ("/settings/sso", "SSO / SCIM / CAC", "platform"),
        ("/settings/time", "Time / NTP", "platform"),
    ]),
]

# Sub-headings inside a section: (section key) -> [(sub-heading, {hrefs})], in task order. Items not listed sit in an
# unlabelled block first. The sub-headings are labels only (no extra clicks); every block is alphabetical.
SUBS = {
    "assets": [("Assets", {"/assets", "/cmdb/sync", "/cloud", "/assets/lifecycle/property", "/software"}),
               ("Network", {"/circuits", "/ipam/dhcp", "/ipam/dns", "/ipam", "/ipsec", "/ports", "/topology"}),
               ("Data center", {"/dcim", "/dcim/library", "/dcim/pdus"})],
    "ops": [("Patching", {"/netpatch", "/patching"}),
            ("Monitoring", {"/monitoring", "/logs", "/flows", "/health"}),
            ("Automation & backups", {"/jobs", "/backups", "/netcfg", "/netcfg/exports"}),
            ("Lifecycle & certificates", {"/certs", "/certauto", "/assets/lifecycle/eol", "/assets/lifecycle/edge", "/licenses"})],
    "sec": [("Vulnerabilities", {"/posture/cve", "/vulns", "/vulnscan", "/fim", "/findings", "/fwrules", "/isso", "/scans/imports", "/scans", "/vuln-due"}),
            ("Compliance & Audit", {"/approvals", "/evidence-package", "/audit", "/checklists/attestations", "/checklists/manual", "/compliance",
                                    "/conmon", "/library", "/frameworks", "/poam", "/grc", "/sbom"}),
            ("Access", {"/vault", "/pam"})],
}

def sub_of(key, href):
    for name, hrefs in SUBS.get(key, ()):
        if href in hrefs: return name
    return ""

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
    """-> dict(sections=[{name, key, links:[(href,label)], subs:[{name, links}], open}], active=(href,label,section,sub) or None).
    Section order is fixed; inside a section the visible items are grouped under SUBS sub-headings (task order) and
    alphabetized by label (case-insensitive) inside each block. links is the flat list in display order."""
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
            if (path == h or path.startswith(h.rstrip("/") + "/")) and (best is None or len(h) > len(best[0])): best = (h, l, name, sub_of(key, h))
        order = [""] + [n for n, _hs in SUBS.get(key, ())]
        subs = []
        for sn in order:
            blk = sorted([(h, l) for h, l in vis if sub_of(key, h) == sn], key=lambda x: x[1].lower())
            if blk: subs.append({"name": sn, "links": blk})
        secs.append({"name": name, "key": key, "links": [x for b in subs for x in b["links"]], "subs": subs})
    for s in secs: s["open"] = bool(best and best[2] == s["name"])
    return {"sections": secs, "active": best}

def palette_items(u, path="/"):
    """Command palette (Ctrl-K / Cmd-K) entries: every page this user's menu shows, with its section and sub-heading."""
    M = menu_for(u, path)
    out = [{"h": "/", "l": "Home", "s": "", "g": ""}]
    for s in M["sections"]:
        for b in s["subs"]:
            out += [{"h": h, "l": l, "s": s["name"], "g": b["name"]} for h, l in b["links"]]
    return out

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
