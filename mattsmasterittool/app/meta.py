"""Build / runtime identity for About, Diagnostics, and support bundles."""
from __future__ import annotations
import os, time, uuid
from pathlib import Path

APP_NAME = "Matt's Master IT Tool (MMIT)"
APP_VERSION = "0.35.0-beta.2"
RELEASE_CHANNEL = "Public Beta"
LATEST_URL = "https://github.com/firehuge/network-tools/tree/main/mattsmasterittool"
SCHEMA_VERSION = "2026.11.10-release"
STARTED_AT = time.time()
ROOT = Path(__file__).resolve().parent.parent

def _git_commit() -> str:
    for p in (Path("/opt/mmit/data/DEPLOYED_COMMIT"), ROOT / "data" / "DEPLOYED_COMMIT"):
        try:
            t = p.read_text().strip()
            if t: return t[:40]
        except Exception:
            pass
    try:
        import subprocess
        r = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "--short", "HEAD"],
                           capture_output=True, text=True, timeout=2)
        if r.returncode == 0 and r.stdout.strip(): return r.stdout.strip()
    except Exception:
        pass
    return os.environ.get("MMIT_COMMIT", "unknown")

def _build_date() -> str:
    for p in (Path("/opt/mmit/data/BUILD_DATE"), ROOT / "data" / "BUILD_DATE"):
        try:
            t = p.read_text().strip()
            if t: return t
        except Exception:
            pass
    try:
        return time.strftime("%Y-%m-%d", time.localtime((ROOT / "app").stat().st_mtime))
    except Exception:
        return "unknown"

def install_id() -> str:
    try:
        from .main_p2 import setting, setset
        v = setting("install_id", "") or setting("cfg_install_id", "")
        if v: return v
        try:
            from .p4 import cfgcopy
            return cfgcopy.install_id()
        except Exception:
            pass
        v = uuid.uuid4().hex
        setset("install_id", v)
        return v
    except Exception:
        return "unknown"

def uptime_s() -> int:
    return max(0, int(time.time() - STARTED_AT))

def uptime_human() -> str:
    up = uptime_s()
    return f"{up // 86400}d {up % 86400 // 3600}h {up % 3600 // 60}m"

def build_info() -> dict:
    return {
        "app_name": APP_NAME,
        "version": APP_VERSION,
        "git_commit": _git_commit(),
        "build_date": _build_date(),
        "schema_version": SCHEMA_VERSION,
        "install_id": install_id(),
        "uptime_s": uptime_s(),
        "uptime": uptime_human(),
        "started_at": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(STARTED_AT)),
    }


def supported_devices() -> dict:
    """About page: what each device family supports, built from the live connector tables (so it never drifts).
    Rows and agent platforms are alphabetical."""
    from . import agentless as al, agents as ag
    from .p4 import netcfg, fwretrieve, harden
    from . import certauto
    keys = set(al.VENDORS) | set(netcfg.VENDORS)
    rows = []
    for k in keys:
        label = al.VENDORS[k]["label"] if k in al.VENDORS else netcfg.VENDORS[k]
        rows.append({
            "label": label,
            "monitoring": ", ".join(m.upper() for m in al.VENDORS.get(k, {}).get("methods", [])),
            "backup": ", ".join(m.upper() for m in netcfg.METHODS.get(k, [])),
            "rules": ", ".join(m.upper() for m in fwretrieve.SUPPORTED.get(k, ())),
            "harden": "Yes" if k in harden.FIXES else "",
            "certs": "Yes" if k in certauto.VENDOR_KIND else "",
        })
    rows.sort(key=lambda r: r["label"].lower())
    from .p4 import vulnscan
    return {"devices": rows, "agents": sorted(ag.PLATFORMS.values(), key=str.lower), "vuln_os": vulnscan.SCAN_OS,
            "cert_adapters": [a["label"] for a in certauto.supported_adapters()]}
