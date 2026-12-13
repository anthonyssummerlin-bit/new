"""App-level security helpers: CSRF, login rate-limit, password policy, headers, uploads, safe paths.

Does not rotate existing passwords, sessions, or Fernet keys. Existing logins keep working.
"""
from __future__ import annotations
import os, re, time, secrets, hashlib, logging
from pathlib import Path
from collections import defaultdict
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response, JSONResponse, HTMLResponse
from fastapi import HTTPException

log = logging.getLogger("mmit.security")

# ---- Password policy (NEW passwords only; checkpw unchanged) ----
PW_MIN = 12
def validate_new_password(pw: str) -> str | None:
    """Return error message or None if OK. Does not apply to login of existing hashes."""
    if pw is None or pw == "":
        return "Password required"
    if len(pw) < PW_MIN:
        return f"Password must be at least {PW_MIN} characters"
    if len(pw.encode()) > 72:
        return "Password too long for bcrypt (72 byte limit)"
    if not re.search(r"[A-Za-z]", pw) or not re.search(r"[0-9]", pw):
        return "Password must include at least one letter and one digit"
    return None

# ---- CSRF (session double-submit) ----
CSRF_SESSION_KEY = "_csrf"
SAFE_METHODS = {"GET", "HEAD", "OPTIONS", "TRACE"}
# Machine-to-machine routes only. Browser actions (e.g. /agents/{id}/rotate and /agents/{id}/revoke) are NOT exempt:
# agents themselves talk to /api/agent/* with their own key, never to /agents/*.
CSRF_EXEMPT_PREFIXES = (
    "/api/", "/health", "/status", "/fim/report",
    "/page/",  # on-call token ack links (no session; bearer is the URL token)
)
# Exact exempt (machine callbacks may POST without browser CSRF)
CSRF_EXEMPT_EXACT = {"/api/fim/report", "/api/oncall/page",
                     "/oauth/token"}  # OAuth2 client credentials: machine clients, no session/cookies; authenticated by client secret

def ensure_csrf(session: dict) -> str:
    tok = session.get(CSRF_SESSION_KEY)
    if not tok or not isinstance(tok, str) or len(tok) < 16:
        tok = secrets.token_urlsafe(32)
        session[CSRF_SESSION_KEY] = tok
    return tok

def check_csrf(request: Request) -> bool:
    sess = request.session
    expected = sess.get(CSRF_SESSION_KEY)
    if not expected:
        return False
    got = request.headers.get("x-csrf-token") or request.headers.get("x-csrftoken")
    if not got:
        # form body already consumed by FastAPI — use middleware that peeks before routing
        got = getattr(request.state, "csrf_form_token", None)
    if not got:
        return False
    return secrets.compare_digest(str(expected), str(got))

# ---- Login rate limit / lockout (SQLite; shared across workers) ----
# In-memory dicts remain as a fallback if the DB is unavailable; they are not the source of truth.
_fail: dict[str, list[float]] = defaultdict(list)
_lock_until: dict[str, float] = {}
LOGIN_WINDOW = 15 * 60
LOGIN_MAX_FAIL = 8
LOGIN_LOCK_SECS = 15 * 60
_lockout_ready = False

def _client_ip(request: Request) -> str:
    xff = request.headers.get("x-forwarded-for", "")
    if xff:
        return xff.split(",")[0].strip()[:64]
    return (request.client.host if request.client else "unknown")[:64]

def login_key(request: Request, username: str) -> str:
    return f"{_client_ip(request)}|{username.strip().lower()}"

def migrate_lockout() -> None:
    """Create lockout tables. Uses raw conn() so tenancy SCOPE_HOOK cannot rewrite these."""
    global _lockout_ready
    from .db import conn
    with conn() as c:
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS login_fail(k TEXT NOT NULL, ts REAL NOT NULL);
            CREATE INDEX IF NOT EXISTS ix_login_fail_kts ON login_fail(k, ts);
            CREATE TABLE IF NOT EXISTS login_lock(k TEXT PRIMARY KEY, until REAL NOT NULL);
            """
        )
    _lockout_ready = True

def _lock_conn():
    from .db import conn
    return conn()

def _ensure_lockout() -> bool:
    global _lockout_ready
    if _lockout_ready:
        return True
    try:
        migrate_lockout()
        return True
    except Exception:
        log.exception("login lockout store unavailable; using in-memory fallback")
        return False

def login_is_locked(request: Request, username: str) -> bool:
    k = login_key(request, username)
    now = time.time()
    if _ensure_lockout():
        try:
            with _lock_conn() as c:
                row = c.execute("SELECT until FROM login_lock WHERE k=?", (k,)).fetchone()
                if row and float(row["until"]) > now:
                    return True
                if row and float(row["until"]) <= now:
                    c.execute("DELETE FROM login_lock WHERE k=?", (k,))
            return False
        except Exception:
            log.exception("login_is_locked db read failed")
    return now < _lock_until.get(k, 0)

def login_register_failure(request: Request, username: str) -> None:
    k = login_key(request, username)
    now = time.time()
    cutoff = now - LOGIN_WINDOW
    if _ensure_lockout():
        try:
            with _lock_conn() as c:
                c.execute("DELETE FROM login_fail WHERE k=? AND ts<?", (k, cutoff))
                c.execute("INSERT INTO login_fail(k, ts) VALUES(?,?)", (k, now))
                n = c.execute("SELECT COUNT(*) AS n FROM login_fail WHERE k=? AND ts>=?", (k, cutoff)).fetchone()["n"]
                if n >= LOGIN_MAX_FAIL:
                    c.execute("INSERT INTO login_lock(k, until) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET until=excluded.until",
                              (k, now + LOGIN_LOCK_SECS))
                    log.warning("login lockout for %s", k.split("|")[0])
            return
        except Exception:
            log.exception("login_register_failure db write failed")
    _fail[k] = [t for t in _fail[k] if t >= cutoff]
    _fail[k].append(now)
    if len(_fail[k]) >= LOGIN_MAX_FAIL:
        _lock_until[k] = now + LOGIN_LOCK_SECS
        log.warning("login lockout for %s", k.split("|")[0])

def login_register_success(request: Request, username: str) -> None:
    k = login_key(request, username)
    if _ensure_lockout():
        try:
            with _lock_conn() as c:
                c.execute("DELETE FROM login_fail WHERE k=?", (k,))
                c.execute("DELETE FROM login_lock WHERE k=?", (k,))
        except Exception:
            log.exception("login_register_success db clear failed")
    _fail.pop(k, None)
    _lock_until.pop(k, None)

# ---- Idle session timeout (absolute max_age still set on SessionMiddleware) ----
IDLE_SECS = int(os.environ.get("MMIT_SESSION_IDLE_SECS", str(2 * 3600)))  # 2h idle default
LAST_SEEN_KEY = "_last_seen"

def touch_session(session: dict) -> None:
    session[LAST_SEEN_KEY] = time.time()

def session_idle_expired(session: dict) -> bool:
    last = session.get(LAST_SEEN_KEY)
    if last is None:
        return False  # first request after login will set it
    try:
        return (time.time() - float(last)) > IDLE_SECS
    except Exception:
        return False

# ---- Upload limits ----
MAX_UPLOAD_BYTES = int(os.environ.get("MMIT_MAX_UPLOAD_BYTES", str(32 * 1024 * 1024)))  # 32 MiB
ALLOWED_UPLOAD_EXT = {
    ".csv", ".txt", ".json", ".xml", ".zip", ".xlsx", ".xls", ".pdf",
    ".ckl", ".cklb", ".nessus", ".tar", ".gz", ".tgz", ".mmitbk", ".pem", ".crt", ".cer",
    ".key", ".csr", ".cfg", ".conf", ".config", ".leases", ".spdx", ".cdx",
}

async def read_upload_limited(upload, *, max_bytes: int | None = None, allow_ext: set[str] | None = None) -> bytes:
    """Read UploadFile with size cap and optional extension allow-list. Does not change stored secrets."""
    cap = max_bytes if max_bytes is not None else MAX_UPLOAD_BYTES
    name = (getattr(upload, "filename", None) or "")
    if allow_ext is not None and name:
        ext = Path(name).suffix.lower()
        if ext not in allow_ext:
            raise HTTPException(400, f"File type '{ext or '(none)'}' not allowed")
    raw = await upload.read()
    if len(raw) > cap:
        raise HTTPException(413, f"Upload exceeds {cap} bytes")
    return raw

# ---- Safe path under a root (path traversal) ----
def safe_under(root: str | Path, name: str) -> Path:
    """Resolve name under root; raise 404 if escape attempted or missing."""
    root_p = Path(root).resolve()
    # reject absolute / null / parent
    if not name or name.startswith("/") or ".." in Path(name).parts or "\x00" in name:
        raise HTTPException(404)
    target = (root_p / name).resolve()
    try:
        target.relative_to(root_p)
    except ValueError:
        raise HTTPException(404)
    if not target.is_file():
        raise HTTPException(404)
    return target

# ---- Security headers middleware ----
class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
        # CSP: allow self + inline styles/scripts used by current templates (tighten later)
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
            "script-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
        # HSTS only when request is HTTPS (direct or behind TLS-terminating proxy)
        proto = request.headers.get("x-forwarded-proto", request.url.scheme)
        if proto == "https":
            response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        return response

class SessionIdleMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        # SessionMiddleware must wrap outside; we run inside it
        try:
            sess = request.session
        except AssertionError:
            return await call_next(request)
        path = request.url.path or "/"
        if path.startswith("/static/") or path.startswith("/login") or path.startswith("/setup/first-admin") or path in ("/health", "/status", "/about", "/legal"):
            return await call_next(request)
        if sess.get("uid") and session_idle_expired(sess):
            sess.clear()
            from fastapi.responses import RedirectResponse
            return RedirectResponse("/login?msg=Session%20expired%20due%20to%20inactivity", 303)
        if sess.get("uid"):
            touch_session(sess)
        return await call_next(request)

def _attach_csrf_cookie(response: Response, tok: str) -> Response:
    """Readable cookie so browser JS / e2e clients can send X-CSRF-Token (double-submit with session)."""
    if hasattr(response, "set_cookie"):
        response.set_cookie("csrf_token", tok, httponly=False, samesite="lax", path="/", max_age=8 * 3600)
    return response

def _csrf_cookie_send(send, tok: str):
    """Wrap ASGI send to attach the readable csrf_token cookie (same as _attach_csrf_cookie)."""
    async def send_wrapper(message):
        if message["type"] == "http.response.start":
            r = Response()
            _attach_csrf_cookie(r, tok)
            headers = list(message.get("headers") or [])
            headers.extend((k, v) for k, v in r.raw_headers if k.lower() == b"set-cookie")
            message = {**message, "headers": headers}
        await send(message)
    return send_wrapper

def _replay_receive(body: bytes):
    sent = False
    async def receive():
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.disconnect"}
    return receive

async def _reject_csrf(scope, send, tok: str, accept: str):
    if "application/json" in (accept or ""):
        resp = JSONResponse({"detail": "CSRF validation failed"}, status_code=403)
    else:
        resp = HTMLResponse("<h1>403</h1><p>CSRF validation failed. Reload the page and try again.</p>", status_code=403)
    _attach_csrf_cookie(resp, tok)
    await resp(scope, _replay_receive(b""), send)

class CSRFMiddleware:
    """Pure ASGI CSRF check. Must not use BaseHTTPMiddleware.

    BaseHTTPMiddleware builds a new Request for call_next and does not replay a
    body already read via request.form()/body(). Browser form POSTs send
    csrf_token in the body (no X-CSRF-Token header), so the old middleware
    consumed the stream and FastAPI Form(...) saw an empty body → 422
    missing username/password on /login (and any other form route).
    E2E clients that inject X-CSRF-Token never hit this path.
    """

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        request = Request(scope, receive)
        path = request.url.path or "/"
        try:
            sess = request.session
        except AssertionError:
            await self.app(scope, receive, send)
            return
        tok = ensure_csrf(sess)
        cookie_send = _csrf_cookie_send(send, tok)
        if request.method in SAFE_METHODS:
            await self.app(scope, receive, cookie_send)
            return
        if path in CSRF_EXEMPT_EXACT or any(path.startswith(p) for p in CSRF_EXEMPT_PREFIXES):
            await self.app(scope, receive, cookie_send)
            return
        auth = request.headers.get("authorization", "")
        if auth.lower().startswith("bearer ") or request.headers.get("x-mmit-proxy-key"):
            await self.app(scope, receive, cookie_send)
            return
        ctype = request.headers.get("content-type", "")
        token = request.headers.get("x-csrf-token") or request.headers.get("x-csrftoken")
        inner_receive = receive
        if not token and ("application/x-www-form-urlencoded" in ctype or "multipart/form-data" in ctype):
            body = await request.body()
            inner_receive = _replay_receive(body)
            # Parse from the cached body on this Request, then close upload spools.
            form = await request.form()
            try:
                token = form.get("csrf_token") or form.get("_csrf")
            finally:
                close = getattr(form, "close", None)
                if close:
                    await close()
            request.state.csrf_form_token = token
        # Cookie alone is NOT accepted (would be sent cross-site). Require form field or X-CSRF-Token header.
        expected = sess.get(CSRF_SESSION_KEY)
        if not expected or not token or not secrets.compare_digest(str(expected), str(token)):
            log.info("CSRF rejected %s %s", request.method, path)
            await _reject_csrf(scope, send, tok, request.headers.get("accept", ""))
            return
        await self.app(scope, inner_receive, cookie_send)
