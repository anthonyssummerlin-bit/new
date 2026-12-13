"""MMIT "Check for updates" (About page button, global admins) and `python -m app.updates`. Shared module: app/toolupdate.py.

Runs only when an admin clicks or runs the command: no background or scheduled checks, no telemetry, no install ID sent.
Looks for `mmit-v*` releases (default repo firehuge/network-tools, public; MMIT_UPDATE_REPO overrides, and
MMIT_UPDATE_TOKEN_FILE allows a private mirror). A download is kept only if SHA256SUMS carries a valid Ed25519
signature from the pinned MMIT release key and the source tarball matches it. Installing is the existing safe
upgrade script (backup, health check, rollback), run by an administrator on the host.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import meta, toolupdate as T

PINNED_KEYS = {"mmit-release-2026-1": "NyA7zlVncBChMZG2C6bNxzHk9UzluaH6JbIM649DLZE="}
REVOKED_KEYS: dict[str, str] = {}
LATEST_URL = os.environ.get("MMIT_LATEST_URL", meta.LATEST_URL)


def spec() -> T.ToolSpec:
    return T.ToolSpec(
        name="mmit", display="MMIT", tag_prefix="mmit-v", current=meta.APP_VERSION, env="MMIT", latest_url=LATEST_URL,
        repo=os.environ.get("MMIT_UPDATE_REPO", "firehuge/network-tools"),
        cli="python -m app.updates", pinned_keys=PINNED_KEYS, revoked_keys=REVOKED_KEYS,
        assets={"server": r"mmit-src-[0-9][0-9A-Za-z.+-]*\.tar\.gz", "container": r"mmit-src-[0-9][0-9A-Za-z.+-]*\.tar\.gz"},
        steps={"server": ['tar -xzf "{path}" -C /tmp',
                          "sudo MMIT_ACCEPT_LICENSE=yes bash /tmp/mmit-src-{version}/install/server/upgrade.sh   (backup, health check, rollback)"],
               "container": ['tar -xzf "{path}" -C /tmp && cd /tmp/mmit-src-{version}/install/container',
                             "sudo MMIT_ACCEPT_LICENSE=yes bash upgrade.sh   (volume backup, rebuild, health check, rollback)"]})


def detect_kind() -> str:
    forced = os.environ.get("MMIT_INSTALL_KIND", "")
    if forced:
        return forced
    if os.path.exists("/.dockerenv") or os.path.exists("/run/.containerenv") or os.environ.get("container"):
        return "container"
    return "server"


def updates_dir() -> Path:
    from .db import DATA_DIR
    return Path(DATA_DIR) / "updates"


def check(pre=None, http_get=None) -> dict:
    r = T.check(spec(), pre=pre, http_get=http_get)
    r["kind"] = detect_kind()
    return r


def download_latest(pre=None, http_get=None, dest=None) -> dict:
    r = check(pre=pre, http_get=http_get)
    if r["status"] != "update-available":
        return r
    rel = r["latest"]
    try:
        v = T.download(spec(), rel, r["kind"], Path(dest or updates_dir()) / rel["version"], http_get=http_get)
    except T.UpdateError as e:
        return {**r, "status": "refused", "message": f"Download refused: {e}"}
    out = {**r, "status": "downloaded", "verified": v,
            "message": f"MMIT {rel['version']} downloaded and verified (signature {v['key_id']}, SHA-256 match). "
                       "An administrator can install it from About (Install), or run the steps below."}
    try:
        save_verified(out)
    except OSError:
        pass
    return out


DISCLAIMER = ("Installing replaces the MMIT application code and restarts the service (a few minutes of downtime). "
              "The upgrade script backs up the database and app first and rolls back if the health check fails. "
              "Provided as is, without warranty (Apache-2.0 sections 7-8).")


def save_verified(r: dict) -> None:
    """After a verified download, remember what was verified (the Install button is offered only for this)."""
    v = r.get("verified") or {}
    ver = (r.get("latest") or {}).get("version") or v.get("version")
    tgz = updates_dir() / str(ver) / f"mmit-src-{ver}.tar.gz"
    if tgz.is_file():
        (updates_dir() / "verified.json").write_text(json.dumps({"version": ver, "sha256": T.sha256_file(tgz), "key_id": v.get("key_id", "")}))


def verified_ready():
    """The verified package that may be installed, or None (missing, changed on disk, or not newer)."""
    try:
        j = json.loads((updates_dir() / "verified.json").read_text())
        tgz = updates_dir() / j["version"] / f"mmit-src-{j['version']}.tar.gz"
        if not tgz.is_file() or T.sha256_file(tgz) != j["sha256"] or not T.newer(j["version"], meta.APP_VERSION):
            return None
        return j
    except (OSError, ValueError, KeyError):
        return None


def request_install(version: str, ack: bool, when: str, at_epoch, who: str, now_epoch=None) -> dict:
    """Write the install request the root helper (mmit-update.path / .timer) picks up. Never runs anything itself."""
    import time
    if not ack:
        return {"ok": False, "message": "Tick the box to acknowledge the disclaimer before installing."}
    v = verified_ready()
    if not v or v["version"] != version:
        return {"ok": False, "message": "Install is only offered after a verified download of a newer version. Download and verify again."}
    t0 = int(now_epoch or time.time())
    if when == "later":
        if not at_epoch or at_epoch <= t0:
            return {"ok": False, "message": "Pick a time in the future for Schedule later."}
        at = int(at_epoch)
    else:
        at = t0
    req = {"version": version, "sha256": v["sha256"], "when": at, "requested_by": who, "requested_at": t0, "acknowledged": True}
    p = updates_dir() / "install-request.json"
    tmp = p.with_suffix(".tmp"); tmp.write_text(json.dumps(req)); os.replace(tmp, p)
    return {"ok": True, "request": req,
            "message": (f"Install of MMIT {version} requested now. The installer service re-verifies the package and runs the safe upgrade; "
                        "this page will be unavailable for a few minutes.") if when != "later" else
                       f"Install of MMIT {version} scheduled. You can cancel it until then."}


def install_state() -> dict:
    out = {}
    for k in ("request", "result"):
        try:
            out[k] = json.loads((updates_dir() / f"install-{k}.json").read_text())
        except (OSError, ValueError):
            out[k] = None
    return out


def cancel_install() -> bool:
    p = updates_dir() / "install-request.json"
    if p.exists():
        p.unlink()
        return True
    return False


# ---- live install status (read-only; the root helper writes install-progress.json, the web app only reads it) ----
STAGES = {  # stage -> (percent, default message); order = checklist order in About
    "queued": (10, "Waiting for the upgrade service / scheduled time"),
    "verifying": (25, "Re-verifying Ed25519 signature and SHA-256 checksum"),
    "backing_up": (45, "Backing up current installation"),
    "installing": (70, "Extracting and applying update"),
    "restarting": (90, "Restarting MMIT service"),
    "completed": (100, "Update complete"),
    "failed": (100, "Update failed"),
}
ACTIVE_STAGES = ("queued", "verifying", "backing_up", "installing", "restarting")
STALL_SECONDS = 30 * 60      # an active stage that has not been refreshed for this long is reported as stalled
RECENT_SECONDS = 15 * 60     # the finished banner is shown on page load for this long
_OK_RESULTS = ("installed", "ok")
_BAD_RESULTS = ("failed", "refused", "rolled_back")


def _read_json(p):
    try:
        j = json.loads(Path(p).read_text())
        return j if isinstance(j, dict) else None
    except (OSError, ValueError):
        return None


def _int(v, default=0):
    try:
        return int(v)
    except (TypeError, ValueError):
        return default


def _iso_epoch(ts):
    import calendar
    import time
    try:
        return calendar.timegm(time.strptime(str(ts), "%Y-%m-%dT%H:%M:%SZ"))
    except (TypeError, ValueError):
        return 0


def _clip(v, n=400):
    return str(v if v is not None else "")[:n]


def install_status(now_epoch=None) -> dict:
    """What the About page shows for an install: current version, stage, percent, message, target and schedule.

    Pure read of install-request.json, install-result.json and install-progress.json (any of them may be missing or
    malformed). Never raises."""
    import time
    now = int(now_epoch or time.time())
    ud = updates_dir()
    req, res, prog = (_read_json(ud / f"install-{k}.json") for k in ("request", "result", "progress"))
    out = {"version": meta.APP_VERSION, "stage": "idle", "percent": 0, "message": "", "target_version": None, "scheduled_for": None,
           "scheduled": False, "active": False, "rolled_back": False, "updated_at": None, "now": now, "request": None, "result": None}
    if res:
        out["result"] = {"version": _clip(res.get("version"), 64), "status": _clip(res.get("status"), 32), "ts": _clip(res.get("ts"), 40), "message": _clip(res.get("message"))}
    if req and req.get("version"):
        when = _int(req.get("when"))
        out["request"] = {"version": _clip(req.get("version"), 64), "requested_by": _clip(req.get("requested_by"), 80), "requested_at": _int(req.get("requested_at")), "when": when}
        out["target_version"] = out["request"]["version"]
        out["updated_at"] = out["request"]["requested_at"] or None
        out["stage"], out["percent"], out["active"] = "queued", STAGES["queued"][0], True
        if when > now:
            out["scheduled"], out["scheduled_for"] = True, when
            out["message"] = "Install scheduled. You can cancel it until it starts."
        else:
            out["message"] = "Waiting for the upgrade service (a scheduled request can take up to 5 minutes)." if when and when < now - 30 else STAGES["queued"][1]
        return out
    stage = str(prog.get("stage")) if prog else ""
    if prog and stage in STAGES:
        upd = _int(prog.get("updated"), 0) or _iso_epoch(prog.get("ts"))
        pct = max(0, min(100, _int(prog.get("percent"), STAGES[stage][0])))
        out.update(stage=stage, percent=pct, message=_clip(prog.get("message")) or STAGES[stage][1], target_version=_clip(prog.get("version"), 64) or None,
                   updated_at=upd or None, rolled_back=bool(prog.get("rolled_back")))
    elif res and res.get("status") == "running":   # an older helper that only writes install-result.json
        out.update(stage="installing", percent=60, message="Installing (upgrade service is running)", target_version=_clip(res.get("version"), 64) or None,
                   updated_at=_iso_epoch(res.get("ts")) or None)
    elif res and res.get("status") in _OK_RESULTS + _BAD_RESULTS:
        ok = res.get("status") in _OK_RESULTS
        out.update(stage="completed" if ok else "failed", percent=100, message=_clip(res.get("message")) or STAGES["completed" if ok else "failed"][1],
                   target_version=_clip(res.get("version"), 64) or None, updated_at=_iso_epoch(res.get("ts")) or None)
    if out["stage"] in ACTIVE_STAGES:
        out["active"] = True
        if out["updated_at"] and now - out["updated_at"] > STALL_SECONDS:
            out.update(stage="failed", active=False, message="The upgrade service stopped reporting progress. Check install-<version>.log in the data/updates folder.")
    if out["stage"] == "completed" and not out["message"]:
        out["message"] = f"Updated to v{out['target_version'] or out['version']}"
    return out


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="python -m app.updates", description="Check for, download and verify a newer MMIT release (only when you run it)")
    p.add_argument("--pre", action="store_true", help="include pre-releases")
    p.add_argument("--download", action="store_true", help="download and verify the newest release")
    p.add_argument("--from", dest="from_dir", help="offline: verify a folder with SHA256SUMS, SHA256SUMS.sig and mmit-src-<v>.tar.gz")
    p.add_argument("--json", action="store_true")
    a = p.parse_args(argv)
    s = spec()
    kind = detect_kind()
    if a.from_dir:
        try:
            v = T.verify_dir(s, a.from_dir, kind)
        except T.UpdateError as e:
            print(f"refused: {e}")
            return 2
        print(f"verified {v['asset']} {v.get('version') or ''} (signature {v['key_id']})")
        for line in T.steps(s, kind, v):
            print("  " + line)
        return 0
    r = download_latest(pre=a.pre or None) if a.download else check(pre=a.pre or None)
    if a.json:
        print(json.dumps(r, indent=2, default=str))
    else:
        print(f"installed: MMIT {s.current} ({kind})")
        T.cli_print(r)
        for line in (r.get("verified") or {}).get("steps", []):
            print("  " + line)
    return {"update-available": 10, "up-to-date": 0, "downloaded": 0, "no-release": 0}.get(r["status"], 1)


if __name__ == "__main__":
    sys.exit(main())
