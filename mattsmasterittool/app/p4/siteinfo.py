"""About, legal notice + first-login ack, Diagnostics, redacted support zip."""
from __future__ import annotations
import io, json, os, re, shutil, sqlite3, tempfile, time, zipfile, logging
from pathlib import Path
from fastapi import APIRouter, Request, Form, Depends, HTTPException
from fastapi.responses import HTMLResponse, Response, RedirectResponse
from ..db import q, ex, now, DATA_DIR, DB_PATH, conn
from ..main import user, require, render, audit, NeedLogin
from ..main_p2 import go, setting, setset
from .. import meta

log = logging.getLogger("mmit.siteinfo")

def optional_user(request: Request):
    """Logged-in user or None (for public About/Legal)."""
    try:
        return user(request)
    except NeedLogin:
        return None
    except Exception:
        return None

router = APIRouter()
SCHEMA = """
CREATE TABLE IF NOT EXISTS legal_acks(
  username TEXT PRIMARY KEY, ts TEXT NOT NULL, version TEXT NOT NULL, ip TEXT);
"""
LEGAL_VERSION = "2026-11-09-apache-2.0"
# Tokens that must never appear in support bundles (test plants known values)
SECRET_PATTERNS = [
    re.compile(r"(?i)(api[_-]?key|secret|password|token|private[_-]?key|bearer)\s*[:=]\s*\S+"),
    re.compile(r"agk_[A-Za-z0-9_-]{8,}"),
    re.compile(r"enr_[A-Za-z0-9_-]{8,}"),
]

def migrate():
    with conn() as c:
        c.executescript(SCHEMA)

def _is_global_admin(u):
    return bool(u and u.get("is_platform_admin"))

LEGAL_TEXT = """MMIT is licensed under the Apache License, Version 2.0 (see LICENSE).

Warranty disclaimer and limitation of liability are those of Apache License 2.0 §§ 7–8: the Work is provided on an AS IS BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND; and no Contributor is liable for damages arising from use of the Work, except as required by applicable law or agreed in writing.

USE AT YOUR OWN RISK. You are responsible for security posture, access controls, backups, encryption keys, patching, network exposure, and compliance. Third-party attributions are in NOTICE and THIRD_PARTY_LICENSES (including the STIG Manager MIT reference for carry-forward design inspiration).

Maintainers include Matt (firehuge). Installer acceptance (typing ACCEPT, or MMIT_ACCEPT_LICENSE=yes) and this in-app acknowledgment confirm you have read LICENSE and this notice.

Notice version: 2026-11-09-apache-2.0
"""

ATTRIBUTIONS = [
    ("Apache License 2.0 (MMIT)", "Apache-2.0", "https://www.apache.org/licenses/LICENSE-2.0"),
    ("STIG Manager (NUWCDIVNPT) — design inspiration", "MIT", "https://github.com/NUWCDIVNPT/stig-manager"),
    ("endoflife.date", "MIT", "https://endoflife.date/"),
    ("FastAPI / Starlette / Uvicorn", "MIT / BSD", "https://fastapi.tiangolo.com/"),
    ("SQLite", "Public domain", "https://www.sqlite.org/"),
    ("cryptography / Fernet", "Apache-2.0 / BSD", "https://cryptography.io/"),
    ("httpx", "BSD", "https://www.python-httpx.org/"),
    ("bcrypt", "Apache-2.0", "https://github.com/pyca/bcrypt/"),
]

def needs_legal_ack(u) -> bool:
    if not _is_global_admin(u): return False
    row = q("SELECT version FROM legal_acks WHERE username=?", (u["username"],), one=True)
    return not row or row.get("version") != LEGAL_VERSION

# ---------- About / Legal ----------
# "Check for updates": only when a global admin clicks (no background check, no telemetry, no install ID).
# Shared code: app/toolupdate.py via app/updates.py (signed SHA256SUMS, SHA-256 match, offline message).
from .. import updates as _upd, toolupdate as _tu


@router.get("/about", response_class=HTMLResponse)
def about(request: Request, u=Depends(optional_user), msg: str = ""):
    return _about(request, u, msg, None, _tu.include_pre(_upd.spec()))  # pre-ticked on a pre-release install


def _about(request, u, msg, result, pre):
    info = meta.build_info()
    license_note = (
        "MMIT is licensed under the Apache License, Version 2.0. "
        "See LICENSE (warranty/liability: §§ 7–8), NOTICE, and THIRD_PARTY_LICENSES. "
        "Third-party attributions are listed below."
    )
    return render(request, "about.html", u, info=info, attributions=ATTRIBUTIONS, supported=meta.supported_devices(),
                  license_note=license_note, legal_version=LEGAL_VERSION, msg=msg,
                  update_result=result, update_html=_tu.render_html(result) if result else "", update_pre=pre,
                  latest_url=_upd.LATEST_URL, update_kind=_upd.detect_kind(),
                  update_ready=_upd.verified_ready() if (u and _is_global_admin(u)) else None,
                  update_state=_upd.install_state() if (u and _is_global_admin(u)) else {}, update_status=_upd.install_status() if (u and _is_global_admin(u)) else {}, update_disclaimer=_upd.DISCLAIMER,
                  is_ga=_is_global_admin(u) if u else False)


@router.get("/about/update-status")
def update_status(request: Request, u=Depends(optional_user)):
    """Live install progress for the About page (global admins only; JSON, never cached). Read-only: the root helper writes the state."""
    from fastapi.responses import JSONResponse
    hdr = {"Cache-Control": "no-store"}
    if not u:
        return JSONResponse({"error": "login", "message": "Sign in to see update status."}, status_code=401, headers=hdr)
    if not _is_global_admin(u):
        return JSONResponse({"error": "forbidden", "message": "Global administrator only"}, status_code=403, headers=hdr)
    return JSONResponse(_upd.install_status(), headers=hdr)


@router.post("/about/update-check", response_class=HTMLResponse)
async def update_check_run(request: Request, u=Depends(user), pre: str = Form(""), action: str = Form("check")):
    if not _is_global_admin(u):
        raise HTTPException(403, "Global administrator only")
    from fastapi.concurrency import run_in_threadpool
    if action == "download":
        r = await run_in_threadpool(lambda: _upd.download_latest(pre=bool(pre)))
    else:
        r = await run_in_threadpool(lambda: _upd.check(pre=bool(pre)))
    audit(u, f"about: update {'download' if action == 'download' else 'check'} ({r.get('status')})")
    return _about(request, u, "", r, bool(pre))


@router.post("/about/update-install", response_class=HTMLResponse)
def update_install(request: Request, u=Depends(user), version: str = Form(""), ack: str = Form(""), when: str = Form("now"), at: str = Form(""), tzoffset: str = Form("0")):
    """Admin-only, after a verified download, with the disclaimer ticked. Writes a request file; a root systemd path/timer unit
    re-verifies and installs. The web app itself never runs as root and never installs anything."""
    if not _is_global_admin(u):
        raise HTTPException(403, "Global administrator only")
    import datetime as _dt
    at_epoch = None
    if when == "later" and at:
        try:
            at_epoch = int(_dt.datetime.fromisoformat(at).replace(tzinfo=_dt.timezone.utc).timestamp()) + int(tzoffset or 0) * 60
        except ValueError:
            at_epoch = None
    r = _upd.request_install(version, ack == "1", when, at_epoch, u["username"])
    audit(u, f"about: update install {'scheduled' if when == 'later' else 'requested'} {version} ({'ok' if r['ok'] else 'refused'})")
    return _about(request, u, r["message"], None, _tu.include_pre(_upd.spec()))


@router.post("/about/update-install/cancel", response_class=HTMLResponse)
def update_install_cancel(request: Request, u=Depends(user)):
    if not _is_global_admin(u):
        raise HTTPException(403, "Global administrator only")
    ok = _upd.cancel_install()
    audit(u, f"about: scheduled update install cancelled ({ok})")
    return _about(request, u, "Scheduled install cancelled." if ok else "Nothing was scheduled.", None, _tu.include_pre(_upd.spec()))


@router.get("/legal", response_class=HTMLResponse)
def legal(request: Request, u=Depends(optional_user), msg: str = ""):
    ack = q("SELECT * FROM legal_acks WHERE username=?", (u["username"],), one=True) if u else None
    return render(request, "legal.html", u, text=LEGAL_TEXT, version=LEGAL_VERSION,
                  ack=ack, must_ack=needs_legal_ack(u) if u else False, msg=msg, is_ga=_is_global_admin(u))

@router.post("/legal/ack")
def legal_ack(request: Request, u=Depends(user), confirm: str = Form("")):
    if not _is_global_admin(u):
        raise HTTPException(403, "Only global administrators acknowledge this notice")
    if confirm.strip().upper() != "I ACKNOWLEDGE":
        return go("/legal", "Type I ACKNOWLEDGE to confirm")
    ip = request.client.host if request.client else ""
    ex("INSERT INTO legal_acks(username,ts,version,ip) VALUES(?,?,?,?) ON CONFLICT(username) DO UPDATE SET ts=excluded.ts, version=excluded.version, ip=excluded.ip",
       (u["username"], now(), LEGAL_VERSION, ip))
    audit(u, f"legal notice acknowledged version={LEGAL_VERSION}")
    return RedirectResponse("/", 303)

# ---------- Diagnostics ----------
def run_health_checks() -> list[dict]:
    """Return list of {name, level, summary, fix} — plain-English fixes."""
    out = []
    def add(name, level, summary, fix=""):
        out.append({"name": name, "level": level, "summary": summary, "fix": fix})

    # DB
    try:
        r = q("PRAGMA integrity_check", one=True)
        v = list(r.values())[0] if r else "?"
        if v == "ok":
            add("Database integrity", "green", "SQLite integrity_check is OK.",
                "No action needed. If this turns red, restore from Settings → Backup & HA.")
        else:
            add("Database integrity", "red", f"integrity_check returned: {v}",
                "Stop making changes. Download a full backup if you can, then restore the newest known-good backup from Settings → Backup & HA.")
    except Exception as e:
        add("Database integrity", "red", f"Could not check DB: {type(e).__name__}",
           "Confirm the MMIT service can open the database file and disk is not full.")

    # Disk
    try:
        du = shutil.disk_usage(DATA_DIR)
        pct = round(100 * du.used / du.total)
        lvl = "red" if pct > 90 else "yellow" if pct > 80 else "green"
        add("Disk space (data)", lvl, f"{pct}% used · {du.free // 2**30} GB free · DB folder {DATA_DIR}",
            "Free disk space (delete old logs/backups you no longer need) or grow the volume. Backups fail when the disk is full.")
    except Exception as e:
        add("Disk space (data)", "yellow", str(e), "Check that the data directory exists and is readable.")

    # Scheduler / modules
    try:
        from . import MODULES
        add("Module loader", "green", f"{len(MODULES)} Phase-4 modules registered.",
            "If a feature is missing after upgrade, re-run install.sh and restart the mmit service.")
    except Exception as e:
        add("Module loader", "red", str(e), "Reinstall / restart MMIT; check journalctl -u mmit for import errors.")

    # Self-backup passphrase
    try:
        has_pp = bool(setting("sb_pass_enc", ""))
        add("Backup encryption passphrase", "green" if has_pp else "yellow",
            "Passphrase is set — downloads can be encrypted." if has_pp else "No backup passphrase set.",
            "Set a passphrase under Settings → Backup & HA so full backups are encrypted at rest.")
    except Exception:
        pass

    # TLS certs (nginx/data)
    cert_paths = [Path("/etc/nginx/ssl"), Path(DATA_DIR) / "certs", Path(DATA_DIR)]
    found = []
    for base in cert_paths:
        if not base.exists(): continue
        for p in base.rglob("*"):
            if p.suffix.lower() in (".crt", ".pem", ".cer") and p.is_file():
                found.append(p)
                break
        if found: break
    if found:
        p = found[0]
        try:
            age_days = (time.time() - p.stat().st_mtime) / 86400
            add("TLS certificate files", "green", f"Found certificate material near {p} (mtime ~{age_days:.0f}d ago).",
                "Renew before expiry; keep private keys out of support bundles (Diagnostics already excludes them).")
        except Exception:
            add("TLS certificate files", "yellow", "Certificate files present but unreadable.",
                "Fix permissions on the certificate directory.")
    else:
        add("TLS certificate files", "yellow", "No obvious TLS cert files found under common paths.",
            "If you terminate TLS on nginx, confirm its cert path. Self-signed lab certs are OK for TEST.")

    # Collectors / recent errors
    try:
        n_err = q("SELECT COUNT(*) n FROM audit WHERE ts > datetime('now','-1 day') AND (action LIKE '%fail%' OR action LIKE '%error%' OR action LIKE '%refused%')", one=True)["n"]
        lvl = "yellow" if n_err else "green"
        add("Recent audit errors (24h)", lvl, f"{n_err} audit rows mentioning fail/error/refused.",
            "Open Admin → audit / relevant module pages. FortiGate 403s usually mean the API user profile lacks read rights — fix on the firewall, not in MMIT.")
    except Exception:
        add("Recent audit errors (24h)", "yellow", "Could not query audit table.", "Run DB integrity check.")

    # Journal / log tail size
    try:
        logp = Path("/var/log/mmit") if Path("/var/log/mmit").exists() else None
        add("Application process", "green", f"Uptime {meta.uptime_human()} · commit {meta.build_info()['git_commit']}",
            "Restart with: sudo systemctl restart mmit — only after a backup if you are troubleshooting corruption.")
    except Exception:
        pass

    # cfg_install / install id
    add("Install identity", "green", f"install_id={meta.install_id()[:12]}… · schema {meta.SCHEMA_VERSION}",
        "Keep install_id stable across restores so offsite object keys stay consistent.")
    return out

@router.get("/diagnostics", response_class=HTMLResponse)
def diagnostics_page(request: Request, u=Depends(user), msg: str = ""):
    if not _is_global_admin(u): raise HTTPException(403, "Global administrator only")
    checks = run_health_checks()
    overall = "red" if any(c["level"] == "red" for c in checks) else "yellow" if any(c["level"] == "yellow" for c in checks) else "green"
    return render(request, "diagnostics.html", u, checks=checks, overall=overall, info=meta.build_info(), msg=msg)

def _mask_settings() -> dict:
    rows = q("SELECT k, v FROM settings ORDER BY k")
    out = {}
    SENSITIVE = ("pass", "secret", "token", "key", "enc", "password", "credential", "smtp")
    for r in rows:
        k, v = r["k"], r["v"] or ""
        if any(s in k.lower() for s in SENSITIVE):
            out[k] = "<redacted>" if v else ""
        elif len(v) > 200:
            out[k] = v[:80] + "…<truncated>"
        else:
            out[k] = v
    return out

def _table_counts() -> dict:
    counts = {}
    with conn() as c:
        tables = [r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
        for t in tables:
            try: counts[t] = c.execute(f'SELECT COUNT(*) FROM "{t}"').fetchone()[0]
            except Exception: counts[t] = -1
    return counts

def _recent_logs(limit_bytes=200_000) -> str:
    chunks = []
    # Prefer journal via systemd if available (no secrets expected in unit logs when we filter)
    try:
        import subprocess
        r = subprocess.run(["journalctl", "-u", "mmit", "-n", "200", "--no-pager"],
                           capture_output=True, text=True, timeout=10)
        if r.returncode == 0:
            chunks.append(r.stdout[-limit_bytes:])
    except Exception:
        pass
    # App server log if present under data
    for cand in (Path(DATA_DIR) / "server.log", Path("/tmp/p3/server.log")):
        if cand.exists():
            try:
                data = cand.read_bytes()[-limit_bytes:].decode("utf-8", "replace")
                chunks.append(f"===== {cand} =====\n{data}")
            except Exception:
                pass
    text = "\n\n".join(chunks) or "(no logs captured)"
    # Redact obvious secret-looking lines
    lines = []
    for line in text.splitlines():
        if any(p.search(line) for p in SECRET_PATTERNS):
            lines.append("[redacted line]")
        elif re.search(r"(?i)password|secret|api_key|private_key|BEGIN (RSA |OPENSSH )?PRIVATE", line):
            lines.append("[redacted line]")
        else:
            lines.append(line)
    return "\n".join(lines)

def build_support_zip() -> bytes:
    """Redacted support bundle with summary.html. Never includes secrets/tokens/device configs/customer bodies."""
    info = meta.build_info()
    checks = run_health_checks()
    settings_m = _mask_settings()
    counts = _table_counts()
    logs = _recent_logs()
    # Explicit exclusions note
    exclusions = [
        "vault / device credentials",
        "encryption keys (secrets.key)",
        "session secrets",
        "raw device config backups (cfg_versions.body)",
        "ticket/change note bodies and customer PII fields",
        "API tokens and enrollment keys",
    ]
    summary = f"""<!doctype html><html><head><meta charset=utf-8><title>MMIT support summary</title>
<style>body{{font-family:system-ui,sans-serif;max-width:900px;margin:2rem auto;padding:0 1rem}}
.pill{{display:inline-block;padding:2px 8px;border-radius:99px;color:#fff;font-size:12px}}
.green{{background:#16a34a}}.yellow{{background:#ca8a04}}.red{{background:#dc2626}}
table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #ddd;padding:6px;text-align:left}}
code{{background:#f3f4f6;padding:1px 4px}}</style></head><body>
<h1>MMIT support summary</h1>
<p>Generated {now()} · version <code>{info['version']}</code> · commit <code>{info['git_commit']}</code></p>
<p><b>This file is readable in any browser — no separate reader required.</b></p>
<h2>Build</h2>
<ul>
<li>App: {info['app_name']}</li>
<li>Version: {info['version']}</li>
<li>Git commit: {info['git_commit']}</li>
<li>Build date: {info['build_date']}</li>
<li>Schema version: {info['schema_version']}</li>
<li>Install ID: {info['install_id']}</li>
<li>Uptime: {info['uptime']} (started {info['started_at']})</li>
</ul>
<h2>Health checks</h2>
<table><tr><th>Check</th><th>Level</th><th>Summary</th><th>What to do</th></tr>
"""
    for c in checks:
        summary += f"<tr><td>{c['name']}</td><td><span class='pill {c['level']}'>{c['level']}</span></td><td>{c['summary']}</td><td>{c['fix']}</td></tr>\n"
    summary += "</table><h2>Excluded from this bundle</h2><ul>" + "".join(f"<li>{x}</li>" for x in exclusions) + "</ul>"
    summary += "<h2>Table counts</h2><pre>" + json.dumps(counts, indent=2) + "</pre>"
    summary += "<h2>Masked settings</h2><pre>" + json.dumps(settings_m, indent=2) + "</pre>"
    summary += "<p class='muted'>See logs.txt and health.json in this zip for details.</p></body></html>"

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as z:
        z.writestr("summary.html", summary)
        z.writestr("version.json", json.dumps(info, indent=2))
        z.writestr("health.json", json.dumps(checks, indent=2))
        z.writestr("settings_masked.json", json.dumps(settings_m, indent=2))
        z.writestr("schema_counts.json", json.dumps({"schema_version": meta.SCHEMA_VERSION, "tables": counts}, indent=2))
        z.writestr("logs.txt", logs)
        z.writestr("README.txt", "Open summary.html in a browser. Secrets, tokens, credentials, device configs, and customer record contents are excluded.\n")
    data = buf.getvalue()
    # Hard fail if known secret markers appear
    lowered = data.lower()
    for bad in (b"begin rsa private key", b"begin openssh private key", b"agk_", b"enr_"):
        if bad in lowered:
            raise RuntimeError("support zip leaked a forbidden marker")
    return data

@router.post("/diagnostics/support-zip")
def support_zip(u=Depends(user)):
    if not _is_global_admin(u): raise HTTPException(403, "Global administrator only")
    data = build_support_zip()
    audit(u, f"diagnostics support zip downloaded ({len(data)} bytes)")
    name = f"mmit-support-{time.strftime('%Y%m%d-%H%M%S')}.zip"
    return Response(data, media_type="application/zip",
                    headers={"Content-Disposition": f"attachment; filename={name}"})

JINJA = {"mmit_build": lambda: meta.build_info(), "mmit_needs_legal": needs_legal_ack}
