"""Backup / restore / HA for MMIT itself.
* Backups: consistent SQLite snapshot (online backup API, integrity-checked) + the data directory (secrets.key, session secret, CA and
  certificate keys, evidence, attachments, content) in a tar.gz with a SHA-256 manifest; optionally encrypted with a passphrase
  (scrypt -> Fernet, header MMITBK1). Scheduled (sb_hours, default 24 h), retention (sb_keep), files 0600 in DATA_DIR/backups.
* One-click restore (Admin + password re-entry): the archive is validated first (whitelisted paths only, hashes, integrity_check, at least
  one local Admin), a pre-restore safety backup is taken, then the database is copied into the live file with the SQLite backup API.
* Postgres option: after each backup the whole database can be mirrored into a PostgreSQL schema `mmit` (built in `mmit_new`, swapped
  in one transaction) for reporting / off-box DR copy.
* HA (warm standby): the primary serves /ha/snapshot to a standby holding a token (token hash stored on the primary). The standby pulls every
  N seconds, restores, keeps its own HA settings, and refuses changes (read-only) until an Admin promotes it. /ha/health returns 200 only on
  the active primary, for keepalived / a load balancer health check."""
import os, io, json, time, tarfile, hashlib, secrets, sqlite3, threading, tempfile, base64, re
import httpx
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from .. import security as sec
from fastapi import APIRouter, Request, Form, Depends, UploadFile, File, HTTPException, Header
from fastapi.responses import Response, JSONResponse, HTMLResponse
from fastapi.concurrency import run_in_threadpool
from .. import db as DB
from ..db import q, ex, now, checkpw, DATA_DIR
from ..isolation import check_data_dir
from ..main import user, require, render, audit, app
from ..main_p2 import go, setting, setset
from .. import cloud
router = APIRouter()
SCHEMA = "CREATE TABLE IF NOT EXISTS sb_log(id INTEGER PRIMARY KEY, ts TEXT, kind TEXT, name TEXT, size INTEGER, who TEXT, ok INTEGER, note TEXT);"
def migrate(): pass
LOCK = threading.Lock()
MAGIC = b"MMITBK1\n"
SKIP_DIRS = {"backups", "mmit-backups", "cis-staging", "__pycache__"}
def bdir():
    d = setting("sb_dir", "") or os.path.join(DATA_DIR, "mmit-backups"); os.makedirs(d, exist_ok=True); return d
def _kdf(pp, salt): return base64.urlsafe_b64encode(Scrypt(salt=salt, length=32, n=2 ** 15, r=8, p=1).derive(pp.encode()))
def encrypt(raw, pp): salt = os.urandom(16); return MAGIC + salt + Fernet(_kdf(pp, salt)).encrypt(raw)
def decrypt(raw, pp):
    if not raw.startswith(MAGIC): return raw
    if not pp: raise ValueError("this backup is encrypted: passphrase required")
    try: return Fernet(_kdf(pp, raw[8:24])).decrypt(raw[24:])
    except Exception: raise ValueError("wrong passphrase or damaged backup")
def passphrase(): return (cloud.dec(setting("sb_pass_enc", "")) or {}).get("p", "")

def build_archive():
    """Returns tar.gz bytes of a consistent snapshot."""
    buf = io.BytesIO(); man = {"created": now(), "format": 1, "files": {}}
    with tempfile.TemporaryDirectory() as td:
        snap = os.path.join(td, "itops.db"); src = sqlite3.connect(DB.DB_PATH, timeout=30); dst = sqlite3.connect(snap)
        with dst: src.backup(dst)
        src.close(); chk = dst.execute("PRAGMA integrity_check").fetchone()[0]; dst.close()
        if chk != "ok": raise RuntimeError("live database failed integrity_check: " + chk)
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            def add(path, arc):
                h = hashlib.sha256(open(path, "rb").read()).hexdigest(); man["files"][arc] = h; tar.add(path, arc, recursive=False)
            add(snap, "itops.db")
            for root, dirs, files in os.walk(DATA_DIR):
                dirs[:] = [d for d in dirs if d not in SKIP_DIRS and not (root == DATA_DIR and os.path.join(root, d) == bdir())]
                for f in files:
                    p = os.path.join(root, f); rel = os.path.relpath(p, DATA_DIR)
                    if rel.startswith("itops.db") or f.endswith(".log") or not os.path.isfile(p) or os.path.islink(p): continue
                    add(p, "files/" + rel)
            mb = json.dumps(man, indent=1).encode(); ti = tarfile.TarInfo("manifest.json"); ti.size = len(mb); ti.mtime = time.time(); tar.addfile(ti, io.BytesIO(mb))
    return buf.getvalue()
def make_backup(who="schedule", kind="auto"):

    import os as _os
    if _os.environ.get("MMIT_E2E") == "1" or _os.environ.get("MMIT_REQUIRE_ISOLATED") == "1":
        check_data_dir(DATA_DIR, label="selfbackup DATA_DIR")
    with LOCK:
        try:
            raw = build_archive(); pp = passphrase()
            data = encrypt(raw, pp) if pp else raw
            name = f"mmit-{time.strftime('%Y%m%d-%H%M%S')}-{kind}.{'mmitbk' if pp else 'tar.gz'}"; path = os.path.join(bdir(), name)
            fd = os.open(path + ".part", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as f: f.write(data)
            os.replace(path + ".part", path)
            note = ""
            if setting("sb_pg_enc", ""):
                try: note = pg_mirror()
                except Exception as e: note = f"Postgres mirror failed: {type(e).__name__}: {e}"[:250]
            ex("INSERT INTO sb_log(ts,kind,name,size,who,ok,note) VALUES(?,?,?,?,?,1,?)", (now(), kind, name, len(data), who, note))
            setset("sb_last", str(time.time())); prune(); return name
        except Exception as e:
            ex("INSERT INTO sb_log(ts,kind,name,size,who,ok,note) VALUES(?,?,?,0,?,0,?)", (now(), kind, "", who, f"{type(e).__name__}: {e}"[:250])); raise
def listing():
    d = bdir(); out = []
    for f in sorted(os.listdir(d), reverse=True):
        if re.fullmatch(r"mmit-(\d{8}-\d{6}-[a-z\-]+\.(mmitbk|tar\.gz)|full-\d{8}-\d{6}\.mmitbk)", f): st = os.stat(os.path.join(d, f)); out.append({"name": f, "size": st.st_size, "ts": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(st.st_mtime))})
    return out
def prune():
    keep = max(1, int(setting("sb_keep", "14") or 14))
    for b in listing()[keep:]: os.remove(os.path.join(bdir(), b["name"]))

def validate(raw, pp):
    """Returns (tar members dict arc->bytes, manifest). Raises ValueError on anything unexpected."""
    tb = decrypt(raw, pp); files = {}
    try: tar = tarfile.open(fileobj=io.BytesIO(tb), mode="r:gz")
    except Exception: raise ValueError("not an MMIT backup (bad archive)")
    for m in tar.getmembers():
        n = m.name
        if not m.isfile() or n.startswith("/") or ".." in n.split("/") or not (n in ("manifest.json", "itops.db") or n.startswith("files/")): raise ValueError(f"unexpected entry in archive: {n!r}")
        files[n] = tar.extractfile(m).read()
    if "manifest.json" not in files or "itops.db" not in files: raise ValueError("manifest or database missing")
    man = json.loads(files.pop("manifest.json"))
    if set(man["files"]) != set(files): raise ValueError("manifest does not match archive contents")
    for n, b in files.items():
        if hashlib.sha256(b).hexdigest() != man["files"][n]: raise ValueError(f"checksum mismatch: {n}")
    with tempfile.NamedTemporaryFile(suffix=".db") as t:
        t.write(files["itops.db"]); t.flush(); c = sqlite3.connect(t.name)
        try:
            if c.execute("PRAGMA integrity_check").fetchone()[0] != "ok": raise ValueError("database in backup failed integrity_check")
            adm = c.execute("SELECT COUNT(*) FROM users WHERE (','||groups||',') LIKE '%,Admin,%' AND COALESCE(source,'local')='local' AND pw_hash IS NOT NULL").fetchone()[0]
        except sqlite3.DatabaseError as e: raise ValueError(f"database in backup unreadable: {e}")
        finally: c.close()
        if not adm: raise ValueError("backup has no local Admin account; restoring it would lock everyone out")
    return files, man
HA_KEEP = ("ha_role", "ha_primary_url", "ha_token_enc", "ha_interval", "ha_verify", "ha_last_sync", "ha_last_error")
def restore(raw, pp, who, safety=True, keep_ha=False):

    import os as _os
    if _os.environ.get("MMIT_E2E") == "1" or _os.environ.get("MMIT_REQUIRE_ISOLATED") == "1":
        check_data_dir(DATA_DIR, label="selfbackup DATA_DIR")
    files, man = validate(raw, pp)
    with LOCK:
        kept = {}
        if keep_ha:
            for k in HA_KEEP:
                v = setting(k, None)
                if v is not None: kept[k] = cloud.dec(v)["t"] if k == "ha_token_enc" and v else v
    if safety: make_backup(who, "pre-restore")
    with LOCK:
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "r.db"); open(p, "wb").write(files.pop("itops.db"))
            src = sqlite3.connect(p); live = sqlite3.connect(DB.DB_PATH, timeout=60)
            with live: src.backup(live)
            src.close(); live.close()
        for arc, b in files.items():
            dest = os.path.join(DATA_DIR, arc[len("files/"):]); real = os.path.realpath(dest)
            if not real.startswith(os.path.realpath(DATA_DIR) + os.sep): continue
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            fd = os.open(dest + ".rst", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as f: f.write(b)
            os.replace(dest + ".rst", dest)
        for k, v in kept.items(): setset(k, cloud.enc({"t": v}) if k == "ha_token_enc" else v)
    if not keep_ha: ex("INSERT INTO sb_log(ts,kind,name,size,who,ok,note) VALUES(?,?,?,?,?,1,?)", (now(), "restore", man.get("created", ""), len(raw), who, f"restored backup created {man.get('created')}"))
    return man

# ---------------- Postgres mirror ----------------
def pg_mirror():
    import psycopg
    url = cloud.dec(setting("sb_pg_enc", ""))["url"]; src = sqlite3.connect(DB.DB_PATH, timeout=30); n = rows = 0
    try:
        with psycopg.connect(url, connect_timeout=15) as pg:
            with pg.cursor() as cur:
                cur.execute("DROP SCHEMA IF EXISTS mmit_new CASCADE"); cur.execute("CREATE SCHEMA mmit_new")
                for (t,) in src.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"):
                    cols = src.execute(f'PRAGMA table_info("{t}")').fetchall(); data = src.execute(f'SELECT * FROM "{t}"').fetchall()
                    types = []
                    for i, c in enumerate(cols):
                        d = (c[2] or "").upper(); ty = "BIGINT" if "INT" in d else "DOUBLE PRECISION" if any(x in d for x in ("REAL", "FLOA", "DOUB")) else "TEXT"
                        if ty == "BIGINT" and any(r[i] is not None and not isinstance(r[i], int) for r in data): ty = "DOUBLE PRECISION"
                        if ty == "DOUBLE PRECISION" and any(r[i] is not None and not isinstance(r[i], (int, float)) for r in data): ty = "TEXT"
                        types.append(ty)
                    cur.execute(f'CREATE TABLE mmit_new."{t}" (' + ", ".join(f'"{c[1]}" {ty}' for c, ty in zip(cols, types)) + ")")
                    conv = lambda v, ty: None if v is None else (v.hex() if isinstance(v, bytes) else str(v) if ty == "TEXT" else v)
                    with cur.copy(f'COPY mmit_new."{t}" (' + ", ".join(f'"{c[1]}"' for c in cols) + ") FROM STDIN") as cp:
                        for r in data: cp.write_row([conv(v, ty) for v, ty in zip(r, types)])
                    n += 1; rows += len(data)
                cur.execute("DROP SCHEMA IF EXISTS mmit CASCADE"); cur.execute("ALTER SCHEMA mmit_new RENAME TO mmit")
    finally: src.close()
    return f"Postgres mirror: {n} tables, {rows} rows"

# ---------------- HA ----------------
_role = {"v": None, "t": 0}
def role():
    if time.time() - _role["t"] > 3: _role.update(v=setting("ha_role", "primary") or "primary", t=time.time())
    return _role["v"]
RO_ALLOW = ("/login", "/logout", "/settings/backup/ha", "/settings/backup/promote", "/ha/")
@app.middleware("http")
async def standby_readonly(request: Request, call_next):
    # role() may read SQLite; never on the event loop (a restore holding the DB would freeze every request)
    if request.method not in ("GET", "HEAD", "OPTIONS") and not request.url.path.startswith(RO_ALLOW) and await run_in_threadpool(role) == "standby":
        return HTMLResponse("<h1>Standby node (read-only)</h1><p>This MMIT server is a warm standby. Make changes on the primary, or promote this node in Settings → Backup &amp; HA.</p>", 503)
    return await call_next(request)
def _tok_ok(auth):
    h = setting("ha_token_hash", "")
    return bool(h) and auth.startswith("Bearer ") and secrets.compare_digest(hashlib.sha256(auth[7:].encode()).hexdigest(), h)
@router.get("/ha/snapshot")
def snapshot(authorization: str = Header("")):
    if role() != "primary" or not _tok_ok(authorization):
        raise HTTPException(403, "HA snapshot: this is a machine endpoint for the warm standby. It needs the standby's bearer token and answers only on the primary node; it is not a page for signed-in users.")
    data = encrypt(build_archive(), authorization[7:]); ex("INSERT INTO audit(ts,who,action) VALUES(?,?,?)", (now(), "ha-standby", "HA snapshot served to standby"))
    return Response(data, media_type="application/octet-stream")
@router.get("/ha/health")
def health():
    if _ha_busy.locked():   # a sync is restoring this node right now: answer from the cached role, never wait on the DB
        r0 = _role["v"] or "primary"; return JSONResponse({"role": r0, "ok": r0 == "primary", "syncing": True}, 200 if r0 == "primary" else 503)
    try: q("SELECT 1")
    except Exception: return JSONResponse({"role": role(), "ok": False}, 503)
    return JSONResponse({"role": role(), "ok": role() == "primary"}, 200 if role() == "primary" else 503)
def status():
    """Full HA detail (role, last sync, lag, last error) — for the Backup & HA page and authenticated callers only."""
    ls = setting("ha_last_sync", ""); lag = round(time.time() - float(ls), 1) if ls else None; err = setting("ha_last_error", "")
    try: q("SELECT 1"); db_ok = True
    except Exception: db_ok = False
    if role() == "standby":
        iv = max(30, int(setting("ha_interval", "300") or 300)); ok = db_ok and not err and lag is not None and lag <= 3 * iv
    else: ok = db_ok
    return {"ok": ok, "role": role(), "last_sync": ls, "lag_s": lag, "last_error": err}
def _status_authorized(request, authorization):
    """Details need either the HA bearer token (primary: token hash; standby: its stored token) or a signed-in global administrator."""
    if authorization.startswith("Bearer "):
        if _tok_ok(authorization): return True
        mine = (cloud.dec(setting("ha_token_enc", "")) or {}).get("t", "")
        if mine and secrets.compare_digest(authorization[7:], mine): return True
    try:
        uid = request.session.get("uid")
        r = q("SELECT COALESCE(platform_admin,0) pa, COALESCE(active,1) act FROM users WHERE id=?", (uid,), one=True) if uid else None
        return bool(r and r["pa"] and r["act"])
    except Exception: return False
@router.get("/ha/status")
def status_route(request: Request, authorization: str = Header("")):
    """Unauthenticated callers (monitoring probes) get only {"ok": true|false}; role, sync times and errors need auth or the HA token."""
    st = status()
    if not _status_authorized(request, authorization): return JSONResponse({"ok": st["ok"]}, 200 if st["ok"] else 503)
    return JSONResponse(st, 200 if st["ok"] else 503)
def sync_once():
    url = setting("ha_primary_url", ""); tok = (cloud.dec(setting("ha_token_enc", "")) or {}).get("t", "")
    if not url or not tok: raise RuntimeError("standby not configured")
    r = httpx.get(url.rstrip("/") + "/ha/snapshot", headers={"Authorization": "Bearer " + tok}, timeout=300, verify=setting("ha_verify", "on") == "on")
    r.raise_for_status(); restore(r.content, tok, "ha-standby", safety=False, keep_ha=True)
    setset("ha_last_sync", str(time.time())); setset("ha_last_error", "")
_ha_busy = threading.Lock()
def _sync_bg():
    if not _ha_busy.acquire(blocking=False): return
    try: sync_once()
    except Exception as e: setset("ha_last_error", f"{now()} {type(e).__name__}: {e}"[:250])
    finally: _ha_busy.release()
def tick():
    h = float(setting("sb_hours", "24") or 0)
    if h > 0 and time.time() - float(setting("sb_last", "0") or 0) >= h * 3600 and not LOCK.locked() and role() == "primary":
        threading.Thread(target=lambda: _safe(make_backup), daemon=True).start()
    if role() == "standby":
        iv = max(30, int(setting("ha_interval", "300") or 300)); ls = float(setting("ha_last_sync", "0") or 0); le = setting("ha_last_error", "")
        if time.time() - ls >= iv and not _ha_busy.locked(): threading.Thread(target=_sync_bg, daemon=True).start()
def _safe(f):
    try: f()
    except Exception: pass

# ---------------- web ----------------
@router.get("/settings/backup")
def page(request: Request, u=Depends(user)):
    require(u, "Admin")
    return render(request, "selfbackup.html", u, msg=request.query_params.get("msg"), backups=listing(), log=q("SELECT * FROM sb_log ORDER BY id DESC LIMIT 15"),
                  c={"hours": setting("sb_hours", "24"), "keep": setting("sb_keep", "14"), "dir": bdir()}, has_pass=bool(setting("sb_pass_enc", "")),
                  has_pg=bool(setting("sb_pg_enc", "")), role=role(), ha=status(), primary_url=setting("ha_primary_url", ""), interval=setting("ha_interval", "300"),
                  has_token=bool(setting("ha_token_hash", "")), new_token=request.session.pop("ha_new_token", None))
@router.post("/settings/backup/settings")
def save(u=Depends(user), hours: str = Form("24"), keep: str = Form("14"), passphrase_new: str = Form(""), clear_pass: str = Form(""), pg_url: str = Form(""), clear_pg: str = Form("")):
    require(u, "Admin")
    setset("sb_hours", str(max(0.0, float(hours or 0)))); setset("sb_keep", str(max(1, int(keep or 14))))
    if clear_pass: setset("sb_pass_enc", "")
    elif passphrase_new:
        if len(passphrase_new) < 12: return go("/settings/backup", "Passphrase must be at least 12 characters")
        setset("sb_pass_enc", cloud.enc({"p": passphrase_new}))
    if clear_pg: setset("sb_pg_enc", "")
    elif pg_url.strip():
        if not pg_url.startswith(("postgresql://", "postgres://")): return go("/settings/backup", "Postgres URL must start with postgresql://")
        setset("sb_pg_enc", cloud.enc({"url": pg_url.strip()}))
    audit(u, "backup settings changed"); return go("/settings/backup", "Saved")
@router.post("/settings/backup/run")
def run(u=Depends(user)):
    require(u, "Admin")
    try: n = make_backup(u["username"], "manual")
    except Exception as e: return go("/settings/backup", f"Backup failed: {e}"[:200])
    audit(u, f"backup created {n}"); return go("/settings/backup", f"Backup created: {n}")
def _bpath(name):
    if not re.fullmatch(r"mmit-(\d{8}-\d{6}-[a-z\-]+\.(mmitbk|tar\.gz)|full-\d{8}-\d{6}\.mmitbk)", name): raise HTTPException(404)
    p = os.path.join(bdir(), name)
    if not os.path.exists(p): raise HTTPException(404)
    return p
@router.get("/settings/backup/download/{name}")
def download(name: str, u=Depends(user)):
    require(u, "Admin"); p = _bpath(name); audit(u, f"backup DOWNLOADED {name} (contains server keys)")
    return Response(open(p, "rb").read(), media_type="application/octet-stream", headers={"Content-Disposition": f"attachment; filename={name}"})
@router.post("/settings/backup/delete/{name}")
def delete(name: str, u=Depends(user)):
    require(u, "Admin"); os.remove(_bpath(name)); audit(u, f"backup deleted {name}"); return go("/settings/backup", "Deleted")
def _reauth(u, password):
    row = q("SELECT pw_hash FROM users WHERE id=?", (u["id"],), one=True)
    if not row or not checkpw(password, row["pw_hash"] or ""):
        audit(u, "restore refused: password re-entry failed"); raise HTTPException(403, "Password re-entry failed")
@router.post("/settings/backup/restore/{name}")
def restore_one(name: str, u=Depends(user), password: str = Form(...), passphrase_in: str = Form(""), confirm: str = Form("")):
    require(u, "Admin"); _reauth(u, password)
    if confirm != "RESTORE": return go("/settings/backup", "Type RESTORE to confirm")
    try: man = restore(open(_bpath(name), "rb").read(), passphrase_in or passphrase(), u["username"])
    except ValueError as e: audit(u, f"restore of {name} refused: {e}"); return go("/settings/backup", f"Restore refused: {e}")
    audit(u, f"RESTORED backup {name} (created {man.get('created')})"); return go("/settings/backup", f"Restored {name}. A pre-restore backup was taken first.")
@router.post("/settings/backup/upload-restore")
async def upload_restore(u=Depends(user), password: str = Form(...), passphrase_in: str = Form(""), confirm: str = Form(""), file: UploadFile = File(...)):
    require(u, "Admin"); _reauth(u, password)
    if confirm != "RESTORE": return go("/settings/backup", "Type RESTORE to confirm")
    try: man = restore(await sec.read_upload_limited(file, max_bytes=int(os.environ.get('MMIT_MAX_BACKUP_UPLOAD_BYTES', str(512*1024*1024)))), passphrase_in or passphrase(), u["username"])
    except ValueError as e: audit(u, f"uploaded restore refused: {e}"); return go("/settings/backup", f"Restore refused: {e}")
    audit(u, f"RESTORED uploaded backup {file.filename} (created {man.get('created')})"); return go("/settings/backup", "Restored uploaded backup. A pre-restore backup was taken first.")
@router.post("/settings/backup/ha")
def ha_cfg(request: Request, u=Depends(user), mode: str = Form(...), primary_url: str = Form(""), token: str = Form(""), interval: str = Form("300"), verify: str = Form("")):
    require(u, "Admin")
    if mode == "primary-token":
        t = secrets.token_urlsafe(32); setset("ha_token_hash", hashlib.sha256(t.encode()).hexdigest()); request.session["ha_new_token"] = t
        audit(u, "HA: new standby token issued"); return go("/settings/backup", "New standby token issued (shown once)")
    if mode == "standby":
        if not re.match(r"^https?://", primary_url) or not token: return go("/settings/backup", "Primary URL and token required")
        setset("ha_primary_url", primary_url.strip()); setset("ha_token_enc", cloud.enc({"t": token.strip()})); setset("ha_interval", str(max(30, int(interval or 300))))
        setset("ha_verify", "on" if verify else "off"); setset("ha_role", "standby"); _role["t"] = 0
        audit(u, f"HA: this node set to STANDBY of {primary_url}"); return go("/settings/backup", "This node is now a read-only standby; first sync starts within a minute")
    raise HTTPException(400)
@router.post("/settings/backup/ha/sync")
def ha_sync(u=Depends(user)):
    require(u, "Admin")
    if not _ha_busy.acquire(timeout=600): return go("/settings/backup", "A sync is already running; try again in a minute")
    try: sync_once()
    except Exception as e: setset("ha_last_error", f"{now()} {type(e).__name__}: {e}"[:250]); return go("/settings/backup", f"Sync failed: {e}"[:200])
    finally: _ha_busy.release()
    return go("/settings/backup", "Synced from primary")
@router.post("/settings/backup/promote")
def promote(u=Depends(user), password: str = Form(...)):
    require(u, "Admin"); _reauth(u, password); setset("ha_role", "primary"); _role["t"] = 0
    audit(u, "HA: standby PROMOTED to primary"); return go("/settings/backup", "Promoted: this node is now the primary (point DNS / VIP here; demote the old primary)")
# ---------- FortiGate-style one-click full backup + restore preview ----------
@router.post("/settings/backup/download-full")
def download_full(u=Depends(user), passphrase_new: str = Form(""), use_saved: str = Form("")):
    """One-click password-encrypted full backup download (DB + data files + keys). Always encrypted."""
    require(u, "Admin")
    pp = passphrase() if use_saved else ""
    if passphrase_new.strip():
        if len(passphrase_new.strip()) < 12: return go("/settings/backup", "Passphrase must be at least 12 characters")
        pp = passphrase_new.strip()
    if not pp:
        return go("/settings/backup", "Enter a passphrase (or check use saved passphrase) — full backups are always encrypted")
    raw = build_archive()
    data = encrypt(raw, pp)
    name = f"mmit-full-{time.strftime('%Y%m%d-%H%M%S')}.mmitbk"
    path = os.path.join(bdir(), name)
    fd = os.open(path + ".part", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f: f.write(data)
    os.replace(path + ".part", path)
    ex("INSERT INTO sb_log(ts,kind,name,size,who,ok,note) VALUES(?,?,?,?,?,1,?)", (now(), "full-download", name, len(data), u["username"], "encrypted full backup downloaded"))
    audit(u, f"full backup DOWNLOADED {name} (contains server keys)")
    return Response(data, media_type="application/octet-stream", headers={"Content-Disposition": f"attachment; filename={name}"})

def preview_backup(raw, pp):
    """Validate and return a human summary dict without restoring. Raises ValueError."""
    files, man = validate(raw, pp)
    with tempfile.NamedTemporaryFile(suffix=".db") as t:
        t.write(files["itops.db"]); t.flush(); c = sqlite3.connect(t.name)
        try:
            tnames = [r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
            tables = {}
            for tn in tnames:
                try: tables[tn] = c.execute(f'SELECT COUNT(*) FROM "{tn}"').fetchone()[0]
                except Exception: tables[tn] = -1
            users = tables.get("users", 0)
            assets = tables.get("assets", 0)
            cols = [x[1] for x in c.execute("PRAGMA table_info(users)")]
            if "platform_admin" in cols:
                admins = c.execute("SELECT COUNT(*) FROM users WHERE platform_admin=1").fetchone()[0]
            else:
                admins = c.execute("SELECT COUNT(*) FROM users WHERE (','||groups||',') LIKE '%,Admin,%'").fetchone()[0]
        finally:
            c.close()
    return {"created": man.get("created"), "files": sorted(man.get("files", {}).keys()), "n_files": len(man.get("files", {})),
            "tables": tables, "users": users, "assets": assets, "admins": admins,
            "schema_hint": man.get("schema_version") or man.get("version") or ""}

@router.post("/settings/backup/restore-preview")
async def restore_preview(request: Request, u=Depends(user), password: str = Form(...), passphrase_in: str = Form(""),
                          file: UploadFile = File(None), name: str = Form("")):
    require(u, "Admin"); _reauth(u, password)
    if name:
        raw = open(_bpath(name), "rb").read(); src = name
    elif file and file.filename:
        raw = await sec.read_upload_limited(file, max_bytes=int(os.environ.get('MMIT_MAX_BACKUP_UPLOAD_BYTES', str(512*1024*1024)))); src = file.filename
    else:
        return go("/settings/backup", "Choose a backup file or existing backup name")
    try:
        summary = preview_backup(raw, passphrase_in or passphrase())
    except ValueError as e:
        audit(u, f"restore preview refused: {e}")
        return go("/settings/backup", f"Restore preview refused: {e}")
    tok = secrets.token_urlsafe(16)
    prev_dir = os.path.join(bdir(), ".preview"); os.makedirs(prev_dir, exist_ok=True)
    open(os.path.join(prev_dir, tok + ".bin"), "wb").write(raw)
    open(os.path.join(prev_dir, tok + ".json"), "w").write(json.dumps({"src": src, "summary": summary, "who": u["username"], "ts": now()}))
    audit(u, f"restore preview ready {src}")
    return render(request, "selfbackup_restore_preview.html", u, tok=tok, src=src, summary=summary)

@router.post("/settings/backup/restore-confirm")
def restore_confirm(u=Depends(user), password: str = Form(...), passphrase_in: str = Form(""),
                    confirm: str = Form(""), tok: str = Form(...), restart: str = Form("1")):
    require(u, "Admin"); _reauth(u, password)
    if confirm != "RESTORE": return go("/settings/backup", "Type RESTORE to confirm")
    if not re.fullmatch(r"[A-Za-z0-9_-]{10,64}", tok): raise HTTPException(400)
    prev_dir = os.path.join(bdir(), ".preview")
    bin_p = os.path.join(prev_dir, tok + ".bin"); meta_p = os.path.join(prev_dir, tok + ".json")
    if not os.path.exists(bin_p): return go("/settings/backup", "Preview expired — upload again")
    raw = open(bin_p, "rb").read()
    try:
        man = restore(raw, passphrase_in or passphrase(), u["username"], safety=True)
    except ValueError as e:
        audit(u, f"restore confirm refused: {e}"); return go("/settings/backup", f"Restore refused: {e}")
    finally:
        for pth in (bin_p, meta_p):
            try: os.remove(pth)
            except Exception: pass
    audit(u, f"RESTORED via preview (created {man.get('created')})")
    note = "Restored. A pre-restore backup was taken first."
    if restart == "1":
        note += " Restart the mmit service to ensure all workers reload (sudo systemctl restart mmit)."
    return go("/settings/backup", note)

def roundtrip_test_restore(raw, pp) -> dict:
    """Safest design: validate + materialize into a temporary tree only — never touch live DATA_DIR."""
    files, man = validate(raw, pp)
    with tempfile.TemporaryDirectory() as td:
        dbp = os.path.join(td, "itops.db"); open(dbp, "wb").write(files["itops.db"])
        c = sqlite3.connect(dbp)
        try:
            if c.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise ValueError("temp restore integrity_check failed")
            n_users = c.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        finally:
            c.close()
        for arc, b in files.items():
            if not arc.startswith("files/"): continue
            dest = os.path.join(td, arc[len("files/"):])
            os.makedirs(os.path.dirname(dest) or td, exist_ok=True)
            open(dest, "wb").write(b)
    return {"ok": True, "created": man.get("created"), "users": n_users, "mode": "temp-only"}

JINJA = {}
