"""Phase 4 modules. Each module exposes SCHEMA (sql), router (APIRouter) and optionally tick() (called by the Phase 4 scheduler)."""
import os, threading, time, logging, importlib
from ..db import conn
MODULES = ["chgctl", "netcfg", "cfgcopy", "fwrules", "fwretrieve", "syslogd", "kb", "oncall", "pam", "backups", "statuspage", "topo", "dcim", "ntp", "grc", "conmon", "approvals", "tenancy", "sso", "vulnscan", "selfbackup", "licenses", "flows", "fim", "dcimx", "ipamx", "sbom", "records", "stigview", "mir", "onboard", "poam", "lifecycle", "siteinfo", "ipsec", "custreport", "cveposture", "mfa", "custdir", "harden", "cisattest", "bod2604", "remedpolicy", "logretention", "auditlog", "bod2602", "cisextras", "tzdisplay", "evidencepkg", "apiread", "tbm", "assetprop", "svcmon", "certauto", "certmon", "opsloop", "patching", "netpatch", "panos_upgrade", "fortigate_upgrade", "cmdbsync", "cfgexport", "agentupdate"]
log = logging.getLogger("mmit.p4")

def mods():
    out = []
    for m in MODULES:
        try: out.append(importlib.import_module(f".{m}", __name__))
        except ModuleNotFoundError as e:
            if e.name and e.name.endswith(m): continue
            raise
    return out

def init13():
    with conn() as c:
        for m in mods():
            if getattr(m, "SCHEMA", None): c.executescript(m.SCHEMA)
    for m in mods():
        if hasattr(m, "migrate"): m.migrate()

def start_background(interval=30):
    def loop():
        while True:
            for m in mods():
                if hasattr(m, "tick"):
                    try: m.tick()
                    except Exception: log.exception("p4 tick %s", m.__name__)
            time.sleep(interval)
    threading.Thread(target=loop, daemon=True, name="mmit-p4").start()
    for m in mods():
        if hasattr(m, "start"):
            try: m.start()
            except Exception: log.exception("p4 start %s", m.__name__)

def register(app, templates):
    for m in mods():
        if getattr(m, "router", None): app.include_router(m.router)
        for k, v in getattr(m, "JINJA", {}).items(): templates.env.globals[k] = v
