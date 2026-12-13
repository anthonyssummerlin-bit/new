"""Fortinet FortiGate (FortiOS) live REST API pre-flight and gated upgrade / downgrade execution for Network patching (/netpatch).

Page: GET /netpatch/plans/{id}/fortigate. Read-only pre-flight: POST /netpatch/plans/{id}/fortigate/preflight. Gated execution:
POST /netpatch/plans/{id}/fortigate/execute. Progress: GET /netpatch/plans/{id}/fortigate/exec.json.

Upgrade path (pure helpers, generic FortiOS practice):
* Versions are parsed into tuples ('v7.4.5', '7.4.5', 'FortiOS v7.2.10 build1706'); never string-compared.
* Feature trains (6.4, 7.0, 7.2, 7.4, 7.6) are not skipped: a jump across more than one train (7.0.x -> 7.4.x) is a multi-hop
  upgrade. When FortiGuard (GET /api/v2/monitor/system/firmware) offers an image in every intermediate train, MMIT follows that
  recommended path one hop at a time (backup once, then upgrade + recovery verify per hop). Otherwise the pre-flight blocks the
  plan unless the operator explicitly acknowledges a direct multi-train jump.
* Downgrade (typed DOWNGRADE) is a direct image load for lab rollback testing: FortiOS may drop configuration syntax that only exists
  in the newer release, so a pre-upgrade config backup is mandatory (taken automatically before the image is loaded).
* HA: standalone vs a-p / a-a from /api/v2/cmdb/system/ha, members from /api/v2/monitor/system/ha-peer and cluster sync from
  /api/v2/monitor/system/ha-checksums. Out-of-sync clusters are a blocker. With uninterruptible-upgrade enabled FortiOS upgrades the
  secondary / passive members first automatically.

Security: the API token comes from the device's saved API credential (Monitoring > device credentials, encrypted at rest) and is
sent ONLY as 'Authorization: Bearer <token>' (never as access_token in a query string). It is never logged, audited, stored in the
plan / execution evidence or rendered. Config backups are hashed (SHA-256 + byte size + timestamp); the raw config is never stored in
the plan, the DB or logs. TLS verification is on by default; a lab with a self-signed certificate has to tick the explicit opt-in.
Gates: CSRF (middleware), Network / admin role, organization write scope (other orgs' plans are 404), FortiGate plans only,
approved / in-progress plan, every pre-flight checklist item ticked, a passing pre-flight for the same target and typed confirmation."""
import base64, hashlib, json, os, re, threading, time
from dataclasses import dataclass
from functools import total_ordering
from fastapi import APIRouter, Request, Depends, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse
from ..db import q, ex, now
from ..main import user, require, audit, render
from ..main_p2 import go
from . import netpatch as N
from . import tenancy as ten

router = APIRouter()
SCHEMA = """
CREATE TABLE IF NOT EXISTS fortigate_patch_exec(id INTEGER PRIMARY KEY, plan_id INTEGER UNIQUE, org_id INTEGER, direction TEXT, target_version TEXT,
  status TEXT DEFAULT 'none', current_step TEXT DEFAULT '', vdom TEXT DEFAULT 'root', tls_verify INTEGER DEFAULT 1, source TEXT DEFAULT 'fortiguard',
  ack_multihop INTEGER DEFAULT 0, preflight_json TEXT DEFAULT '{}', path_json TEXT DEFAULT '{}', steps_json TEXT DEFAULT '[]',
  evidence_json TEXT DEFAULT '{}', error TEXT DEFAULT '', created TEXT, updated TEXT, who TEXT);
"""
VENDOR = "fortigate"
CONFIRM = {"upgrade": "UPGRADE", "downgrade": "DOWNGRADE"}
SOURCES = ("fortiguard", "upload")
STEP_KINDS = ("preflight", "backup", "upgrade", "verify_online", "completed", "failed")
KNOWN_TRAINS = ("6.0", "6.2", "6.4", "7.0", "7.2", "7.4", "7.6")
CPU_WARN, MEM_WARN = 80, 85
UNLICENSED_HINT = ("FortiGuard offers no firmware images to this FortiGate (unlicensed / no FortiCare support, FortiGuard unreachable or the API "
                   "admin lacks permission). FortiGuard downloads will fail: download the .out image from the Fortinet support site and re-run the "
                   "pre-flight with Image source = Upload a firmware file (source: upload).")

# Test / lab hooks: SCHEME 'http' lets unit tests talk to a local fake FortiOS API; poll interval / limit for reboot recovery.
SCHEME = os.environ.get("MMIT_FGTUPG_SCHEME", "https")
RUN_SYNC = os.environ.get("MMIT_FGTUPG_SYNC") == "1"
POLL_S = float(os.environ.get("MMIT_FGTUPG_POLL_S", "20"))       # recovery poll interval (seconds)
POLLS = int(os.environ.get("MMIT_FGTUPG_POLLS", "120"))          # recovery poll limit (40 min at 20 s)
TIMEOUT_S = 60
_threads, _uploads = {}, {}


# ---------------------------------------------------------------- versions + upgrade path (pure)
_VER_RE = re.compile(r"v?(\d+)\.(\d+)\.(\d+)(?:[ ,\-]*(?:build|b)\s*0*(\d+))?", re.I)


@total_ordering
@dataclass(frozen=True)
class FgtVer:
    major: int
    minor: int
    patch: int
    build: int = 0

    @classmethod
    def parse(cls, s):
        m = _VER_RE.search(str(s or ""))
        if not m: raise ValueError(f"not a FortiOS version: {s!r}")
        return cls(int(m[1]), int(m[2]), int(m[3]), int(m[4] or 0))

    @classmethod
    def maybe(cls, s):
        try: return cls.parse(s)
        except ValueError: return None

    def key(self): return (self.major, self.minor, self.patch)
    def __lt__(self, o): return self.key() < o.key()
    def __eq__(self, o): return isinstance(o, FgtVer) and self.key() == o.key()
    def __hash__(self): return hash(self.key())
    @property
    def train(self): return f"{self.major}.{self.minor}"
    @property
    def tkey(self): return (self.major, self.minor)
    def __str__(self): return f"{self.major}.{self.minor}.{self.patch}"


def _tk(t): a, b = t.split("."); return (int(a), int(b))


def _avail(available):
    """[{'version', 'id'}] -> {FgtVer: image id} (FortiGuard image ids, used as 'filename' with source fortiguard)."""
    out = {}
    for x in available or []:
        v = FgtVer.maybe(x.get("version") if isinstance(x, dict) else x)
        if v is not None: out[v] = (x.get("id") if isinstance(x, dict) else "") or ""
    return out


def plan_path(current, target, available=None, ack_multihop=False, source="fortiguard"):
    """-> {'direction', 'current', 'target', 'hops': [{'version', 'image_id', 'why'}], 'multi_hop', 'intermediate', 'errors', 'warnings', 'advisories'}"""
    out = {"direction": "none", "current": str(current or ""), "target": str(target or ""), "hops": [], "multi_hop": False, "intermediate": [],
           "errors": [], "warnings": [], "advisories": []}
    cur, tgt = FgtVer.maybe(current), FgtVer.maybe(target)
    if cur is None or tgt is None:
        out["errors"].append(f"Cannot read the FortiOS versions (current {current or '?'}, target {target or '?'})."); return out
    out["current"], out["target"] = str(cur), str(tgt)
    if cur == tgt:
        out["errors"].append(f"FortiOS {tgt} is already running."); return out
    av = _avail(available)
    down = tgt < cur
    out["direction"] = "downgrade" if down else "upgrade"
    if source == "fortiguard" and available is not None and not av:
        out["errors"].append(UNLICENSED_HINT)
    elif source == "fortiguard" and available is not None and tgt not in av:
        out["errors"].append(f"FortiOS {tgt} is not offered by FortiGuard for this model (check the FortiCare support contract, or re-run the pre-flight "
                             "with Image source = Upload a firmware file).")
    trains = sorted({_tk(t) for t in KNOWN_TRAINS} | {v.tkey for v in av})
    lo, hi = min(cur.tkey, tgt.tkey), max(cur.tkey, tgt.tkey)
    mids = [t for t in trains if lo < t < hi]
    out["intermediate"] = [f"{a}.{b}" for a, b in mids]
    if down:
        out["hops"] = [{"version": str(tgt), "image_id": av.get(tgt, ""), "why": f"Downgrade (direct image load) to {tgt}."}]
        out["warnings"].append("Downgrade: FortiOS may drop configuration syntax that exists only in the newer release; the full config backup "
                               "taken before the image is loaded is the safety net (restore it if settings are lost).")
        if mids or cur.tkey != tgt.tkey:
            out["warnings"].append(f"Downgrade across feature trains ({cur.train} -> {tgt.train}): review the config after the reboot and restore the "
                                   f"backup saved on {tgt.train} if needed.")
    else:
        hops = []
        if mids:
            out["multi_hop"] = True
            stones = []
            for t in mids:
                inn = sorted(v for v in av if v.tkey == t)
                stones.append(inn[-1] if inn else None)
            if source == "fortiguard" and stones and all(stones):
                hops = [{"version": str(s), "image_id": av.get(s, ""), "why": f"Recommended FortiGuard upgrade-path hop through {s.train}."} for s in stones]
                out["warnings"].append(f"Multi-hop upgrade {cur.train} -> {tgt.train}: following the FortiGuard upgrade path through "
                                       f"{', '.join(str(s) for s in stones)} (one reboot per hop). Plan a longer window.")
            elif ack_multihop:
                out["warnings"].append(f"Multi-train jump {cur.train} -> {tgt.train} skips {', '.join(out['intermediate'])}: direct jump ACKNOWLEDGED by the "
                                       "operator (verify the FortiOS upgrade path tool allows it for this model).")
            else:
                out["errors"].append(f"Multi-train jump {cur.train} -> {tgt.train} skips {', '.join(out['intermediate'])}: FortiOS upgrades step through every "
                                     "feature train. FortiGuard does not offer the intermediate images" + (" (uploaded image = one hop)" if source == "upload" else "") +
                                     "; acknowledge a direct jump explicitly or plan the intermediate hops.")
        hops.append({"version": str(tgt), "image_id": av.get(tgt, ""), "why": f"Upgrade to the target {tgt}."})
        out["hops"] = hops
    out["advisories"] = advisories(out["direction"])
    return out


def advisories(direction="upgrade", ha_mode="", uninterruptible=None):
    a = ["Config backup: MMIT downloads a full (scope=global) backup and records its SHA-256 before loading any image; keep your own "
         "off-box copy too (System > Configuration > Backup).",
         "Release notes and the FortiOS upgrade path tool: check the supported path, known issues and the minimum FortiManager / "
         "FortiAnalyzer versions for the target.",
         "FortiManager / FortiAnalyzer first: they must run an equal or higher version than the FortiGates they manage.",
         "Resources: a FortiGate in conserve mode (high memory) can fail an image load; check CPU / memory first."]
    if ha_mode in ("a-p", "a-a"):
        a.append(f"HA ({ha_mode}): with uninterruptible-upgrade enabled FortiOS upgrades the secondary / passive members first, fails over, then "
                 "upgrades the primary automatically." + ("" if uninterruptible in (None, True) else " uninterruptible-upgrade is DISABLED: every member reboots at once."))
    else:
        a.append("HA clusters: FortiOS upgrades the secondary / passive members first automatically when uninterruptible-upgrade is enabled; "
                 "the cluster must be in sync first.")
    if direction == "downgrade":
        a.append("Downgrade: newer-release settings may be lost or rejected; restore the pre-upgrade backup for the target release if needed.")
    return a


# ---------------------------------------------------------------- REST API client (Bearer header only)
class FgtError(Exception):
    def __init__(self, code, msg):
        super().__init__(msg); self.code, self.msg = code, msg


def _scrub(s, token=None):
    s = str(s or "")
    if token: s = s.replace(token, "***")
    s = re.sub(r"(?i)(access_token=)[^&\s]+", r"\1***", s)
    return re.sub(r"(?i)(bearer\s+)[A-Za-z0-9._\-]+", r"\1***", s)[:400]


class Fgt:
    def __init__(self, conn): self.c = conn

    def _url(self, path): return f"{SCHEME}://{self.c['host']}:{self.c.get('port') or 443}{path}"

    def req(self, method, path, params=None, body=None, raw=False, vdom=True):
        import httpx
        params = dict(params or {})
        if vdom and self.c.get("vdom"): params.setdefault("vdom", self.c["vdom"])
        if "access_token" in params: raise FgtError("insecure", "access_token query parameters are never used; the token travels in the Authorization header")
        tok = self.c.get("token") or ""
        try:
            r = httpx.request(method, self._url(path), params=params, json=body, headers={"Authorization": f"Bearer {tok}", "Accept": "application/json"},
                              verify=bool(self.c.get("verify", True)), timeout=TIMEOUT_S)
        except Exception as e:
            raise FgtError("unreachable", f"{self.c.get('label') or 'device'}: " + _scrub(f"{type(e).__name__}: {e}", tok))
        if r.status_code in (401, 403): raise FgtError("auth", f"{path}: HTTP {r.status_code} (API token rejected or the API admin lacks permission / trusted host)")
        if r.status_code >= 400: raise FgtError("http", f"{path}: HTTP {r.status_code}")
        if raw: return r.content
        try: data = r.json()
        except ValueError: raise FgtError("bad_response", f"{path}: response is not JSON")
        if isinstance(data, dict) and data.get("status") not in (None, "success"):
            raise FgtError("api_error", f"{path}: " + _scrub(data.get("error") or data.get("status"), tok))
        return data

    # read-only
    def status(self): return self.req("GET", "/api/v2/monitor/system/status")
    def firmware(self): return self.req("GET", "/api/v2/monitor/system/firmware")
    def ha_config(self): return self.req("GET", "/api/v2/cmdb/system/ha")
    def ha_peers(self): return self.req("GET", "/api/v2/monitor/system/ha-peer")
    def ha_checksums(self): return self.req("GET", "/api/v2/monitor/system/ha-checksums")
    def resources(self): return self.req("GET", "/api/v2/monitor/system/resource/usage")

    def backup(self):
        """Full config (scope=global) as bytes. GET first; FortiOS 7.4+ also accepts POST with a JSON body."""
        try: return self.req("GET", "/api/v2/monitor/system/config/backup", {"scope": "global"}, raw=True, vdom=False)
        except FgtError as e:
            if e.code != "http": raise
            return self.req("POST", "/api/v2/monitor/system/config/backup", body={"destination": "file", "scope": "global"}, raw=True, vdom=False)

    # change
    def upgrade(self, body): return self.req("POST", "/api/v2/monitor/system/firmware/upgrade", body=body, vdom=False)


def parse_status(d):
    r = (d or {}).get("results") or {}
    ver = d.get("version") or r.get("version") or ""
    model = r.get("model") or ((r.get("model_name") or "") + " " + (r.get("model_number") or "")).strip() or ""
    return {"hostname": r.get("hostname") or d.get("hostname") or "", "serial": d.get("serial") or r.get("serial") or "", "model": model,
            "version": str(FgtVer.maybe(ver) or ver or ""), "build": d.get("build") or r.get("build") or ""}


def parse_firmware(d):
    r = (d or {}).get("results") or {}
    cur = r.get("current") or {}
    avail = [{"version": str(FgtVer.maybe(x.get("version")) or x.get("version") or ""), "id": x.get("id") or "", "build": x.get("build") or ""}
             for x in r.get("available") or [] if FgtVer.maybe(x.get("version"))]
    return {"current": str(FgtVer.maybe(cur.get("version")) or cur.get("version") or ""), "available": avail}


def parse_resources(d):
    r = (d or {}).get("results") or {}
    def cur(k):
        v = r.get(k)
        if isinstance(v, list) and v: v = v[0]
        if isinstance(v, dict): v = v.get("current")
        try: return int(v)
        except (TypeError, ValueError): return None
    return {"cpu": cur("cpu"), "mem": cur("mem")}


def ha_summary(cfg, peers, sums):
    """-> {'mode': standalone|a-p|a-a|ha, 'members', 'in_sync': bool|None, 'uninterruptible': bool|None, 'detail'}"""
    c = (cfg or {}).get("results") if cfg else None
    if isinstance(c, list): c = c[0] if c else {}
    c = c or {}
    mode = str(c.get("mode") or "").lower()
    members = [p for p in ((peers or {}).get("results") or []) if isinstance(p, dict)]
    if not mode: mode = "ha" if len(members) > 1 else "standalone"
    if mode == "standalone":
        return {"mode": "standalone", "members": len(members) or 1, "in_sync": True, "uninterruptible": None, "detail": "standalone (no HA cluster)"}
    ui = c.get("uninterruptible-upgrade")
    ui = None if ui is None else str(ui).lower() == "enable"
    if len(members) <= 1:
        # HA is configured but only this unit is up (peer powered off / never joined). Real FortiOS still returns its own
        # checksum row, so there is nothing to compare: not "out of sync", but the unit upgrades and reboots alone (outage).
        who = ", ".join(f"{p.get('hostname') or '?'} ({p.get('serial_no') or '?'})" for p in members) or "this unit"
        return {"mode": mode, "members": len(members) or 1, "in_sync": True, "uninterruptible": ui, "single_member": True,
                "detail": f"HA {mode} configured but only 1 member is up: {who}; no peer to sync with, so it upgrades and reboots as a single unit (traffic outage)"}
    rows = [s for s in ((sums or {}).get("results") or []) if isinstance(s, dict)]
    sync = None
    if rows:
        keys = [json.dumps(s.get("checksum") or {}, sort_keys=True) for s in rows]
        sync = len(set(keys)) == 1 and len(rows) >= max(2, len(members))
    elif members and all("in_sync" in p for p in members):
        sync = all(bool(p.get("in_sync")) for p in members)
    names = ", ".join(f"{p.get('hostname') or '?'} ({p.get('serial_no') or '?'})" for p in members) or "members not listed"
    return {"mode": mode, "members": len(members), "in_sync": sync, "uninterruptible": ui,
            "detail": f"HA {mode}, {len(members)} member(s): {names}; config " + ("in sync" if sync else "OUT OF SYNC" if sync is False else "sync unknown")}


# ---------------------------------------------------------------- CMDB / credentials
def connection(asset, vdom="root", verify=True):
    """Saved API credential for the FortiGate (Monitoring > device credentials, encrypted). The token never leaves this dict."""
    dc = q("SELECT * FROM device_creds WHERE asset_id=? AND enabled=1 AND method='api'", (asset["id"],), one=True)
    if not dc: raise FgtError("no_credential", f"No API credential saved for {asset.get('name')}: add an API device credential (Monitoring) with a FortiOS REST API token.")
    from .. import scanner
    cr = scanner._dec(dc["creds_enc"]) or {}
    tok = cr.get("api_token") or cr.get("token") or cr.get("api_key") or cr.get("key") or cr.get("secret")
    if not tok: raise FgtError("no_credential", f"The API credential for {asset.get('name')} has no REST API token.")
    return {"host": dc.get("host") or asset.get("ip"), "port": dc.get("port") or 443, "token": tok, "vdom": vdom or "root",
            "verify": bool(verify), "label": asset.get("name")}


def _vdom(v):
    v = str(v or "root").strip()
    return v if re.fullmatch(r"[A-Za-z0-9_.\-]{1,31}", v) else "root"


def _exec_row(pid): return q("SELECT * FROM fortigate_patch_exec WHERE plan_id=?", (pid,), one=True)


def _save(pid, org_id, who, **kw):
    kw["updated"] = now()
    if _exec_row(pid):
        ex(f"UPDATE fortigate_patch_exec SET {', '.join(k + '=?' for k in kw)} WHERE plan_id=?", tuple(list(kw.values()) + [pid]))
    else:
        kw.update(plan_id=pid, org_id=org_id, created=now(), who=who)
        ex(f"INSERT INTO fortigate_patch_exec({', '.join(kw)}) VALUES({','.join('?' * len(kw))})", tuple(kw.values()))


def _backup_evidence(dev):
    raw = dev.backup()
    if not raw or len(raw) < 16: raise FgtError("backup_empty", "config backup came back empty")
    return {"sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw), "scope": "global", "ts": now()}


# ---------------------------------------------------------------- pre-flight (read-only)
def live_checks(dev, target, ack_multihop=False, source="fortiguard", with_backup=True):
    """Every read-only call. -> (result dict, path). Never loads an image or reboots."""
    res = {"checks": [], "device": {}, "ha": {}, "resources": {}, "firmware": {}, "backup": {}}

    def chk(name, ok, detail, blocking=True): res["checks"].append({"name": name, "ok": bool(ok), "detail": detail, "blocking": blocking})
    st = parse_status(dev.status()); res["device"] = st
    chk("System status", bool(st["version"]), f"{st['hostname'] or '?'} · {st['model'] or '?'} · serial {st['serial'] or '?'} · FortiOS {st['version'] or '?'}" + (f" build {st['build']}" if st["build"] else ""))
    avail = None
    try:
        fw = parse_firmware(dev.firmware()); avail = fw["available"]
        tv = FgtVer.maybe(target)
        res["firmware"] = {"current": fw["current"], "available": [x["version"] for x in avail][:40], "target_available": any(FgtVer.maybe(x["version"]) == tv for x in avail),
                           "fortiguard": "ok" if avail else "empty"}
        if avail:
            chk("Firmware inventory (FortiGuard)", True, f"current {fw['current'] or st['version']}; {len(avail)} image(s) offered; target {target} " +
                ("offered" if res["firmware"]["target_available"] else "NOT offered"), blocking=False)
        else:
            chk("Firmware inventory (FortiGuard)", source == "upload", "0 images offered. " + UNLICENSED_HINT +
                (" (Upload selected: OK.)" if source == "upload" else ""), blocking=False)
    except FgtError as e:
        res["firmware"] = {"current": "", "available": [], "target_available": False, "fortiguard": "unavailable", "error": e.msg}
        chk("Firmware inventory (FortiGuard)", source == "upload", f"{e.msg}. " + UNLICENSED_HINT + (" (Upload selected: OK.)" if source == "upload" else ""),
            blocking=False)
        avail = [] if source == "fortiguard" else None
    cfg = peers = sums = None
    try: cfg = dev.ha_config()
    except FgtError: cfg = None
    try: peers = dev.ha_peers()
    except FgtError as e: chk("HA peers", False, e.msg)
    ha0 = ha_summary(cfg, peers, None)
    if ha0["mode"] != "standalone":
        try: sums = dev.ha_checksums()
        except FgtError: sums = None
    ha = ha_summary(cfg, peers, sums); res["ha"] = ha
    chk("HA peer / sync status", ha["mode"] == "standalone" or ha["in_sync"] is True, ha["detail"] + ("" if ha["mode"] == "standalone" or ha["in_sync"] else ": resync the cluster before upgrading"))
    if ha.get("single_member"):
        chk("HA peer present", False, "HA is configured but no peer is up: bring the peer online first if this cluster should fail over during the upgrade", blocking=False)
    elif ha["mode"] != "standalone" and ha["uninterruptible"] is False:
        chk("HA uninterruptible-upgrade", False, "disabled: every cluster member reboots at the same time", blocking=False)
    try:
        rs = parse_resources(dev.resources()); res["resources"] = rs
        okr = (rs["cpu"] is None or rs["cpu"] < CPU_WARN) and (rs["mem"] is None or rs["mem"] < MEM_WARN)
        chk("Resource usage", okr, f"CPU {rs['cpu'] if rs['cpu'] is not None else '?'}% · memory {rs['mem'] if rs['mem'] is not None else '?'}%" +
            ("" if okr else f" (above {CPU_WARN}% CPU / {MEM_WARN}% memory: risk of conserve mode)"), blocking=False)
    except FgtError as e:
        chk("Resource usage", False, e.msg, blocking=False)
    if with_backup:
        try:
            b = _backup_evidence(dev); res["backup"] = b
            chk("Config backup reachable", True, f"scope=global · {b['bytes']} bytes · SHA-256 {b['sha256'][:16]}… (content not stored)")
        except FgtError as e:
            chk("Config backup reachable", False, e.msg)
    path = plan_path(st["version"], target, avail, ack_multihop, source)
    path["advisories"] = advisories(path["direction"], ha["mode"], ha["uninterruptible"])
    chk("Upgrade path", not path["errors"], "; ".join(path["errors"]) or f"{path['direction']} in {len(path['hops'])} hop(s): " + " -> ".join(h["version"] for h in path["hops"]))
    res["ok"] = all(c["ok"] for c in res["checks"] if c["blocking"])
    return res, path


def preflight(u, p, a, vdom="root", tls_verify=True, ack_multihop=False, source="fortiguard"):
    who, pid, target = u["username"], p["id"], p["target_version"]
    res = {"ts": now(), "target": target, "vdom": vdom, "tls_verify": bool(tls_verify), "source": source, "ack_multihop": bool(ack_multihop),
           "checks": [], "ok": False, "error": ""}
    try:
        if p.get("vendor") != VENDOR: raise FgtError("unsupported", "Live FortiOS execution is only available for FortiGate plans.")
        dev = Fgt(connection(a, vdom, tls_verify))
        r, path = live_checks(dev, target, ack_multihop, source)
        res.update(r); res["direction"] = path["direction"]; res["current"] = res["device"].get("version")
        _save(pid, p.get("org_id"), who, direction=path["direction"], target_version=target, status="preflight_ok" if res["ok"] else "preflight_failed",
              current_step="", vdom=vdom, tls_verify=1 if tls_verify else 0, source=source, ack_multihop=1 if ack_multihop else 0,
              preflight_json=json.dumps(res), path_json=json.dumps(path), error="")
    except FgtError as e:
        res["error"], res["code"] = e.msg, e.code
        if p.get("vendor") == VENDOR:
            _save(pid, p.get("org_id"), who, target_version=target, status="preflight_failed", vdom=vdom, tls_verify=1 if tls_verify else 0, source=source,
                  ack_multihop=1 if ack_multihop else 0, preflight_json=json.dumps(res), error=e.msg)
    fails = res["error"] or "; ".join(c["name"] for c in res["checks"] if c["blocking"] and not c["ok"])
    N._log(pid, who, f"FortiOS read-only pre-flight (vdom {vdom}, TLS verify {'on' if tls_verify else 'OFF (lab opt-in)'}): " + ("OK" if res["ok"] else "FAILED " + fails))
    audit(u, f"network patching: plan #{pid} FortiOS pre-flight {'ok' if res['ok'] else 'failed'}")
    return res


# ---------------------------------------------------------------- execute (gated)
def gate(u, p, a, confirm, upload=None):
    """-> (ok, code, message). Nothing contacts the device."""
    if p.get("vendor") != VENDOR: return False, "unsupported", "Live FortiOS execution is only available for FortiGate plans."
    if p["status"] not in ("approved", "in_progress"): return False, "not_approved", f"Plan is {p['status']}; it must be approved first."
    pre, _post = N.checklist(VENDOR)
    done = json.loads(p.get("preflight_json") or "{}")
    miss = [t for k, t in pre if not done.get(k)]
    if miss: return False, "checklist", f"{len(miss)} pre-flight checklist item(s) not ticked."
    e = _exec_row(p["id"])
    if e and e["status"] in ("running", "queued"): return False, "running", "An execution is already running for this plan."
    if not e or e["status"] != "preflight_ok" or e["target_version"] != p["target_version"]:
        return False, "no_preflight", "Run the read-only FortiOS pre-flight (passing, for this target) first."
    word = CONFIRM.get(e["direction"] or "", "")
    if not word or (confirm or "").strip() != word: return False, "confirm", f"Type {word or 'the confirmation word'} to confirm the {e['direction'] or ''}."
    if e["source"] == "upload" and not (upload and upload[0] and upload[1]):
        return False, "no_image", "Choose the FortiOS firmware image (.out) to upload."
    return True, "", ""


def _steps(path):
    out = [{"kind": "preflight", "version": path["current"], "label": f"Live pre-flight: device still runs {path['current']}, HA in sync, reachable", "status": "pending"},
           {"kind": "backup", "version": path["current"], "label": "Download full config backup (scope=global); record SHA-256 + timestamp", "status": "pending"}]
    for h in path["hops"]:
        out.append({"kind": "upgrade", "version": h["version"], "label": f"{'Downgrade' if path['direction'] == 'downgrade' else 'Upgrade'} image {h['version']}", "status": "pending"})
        out.append({"kind": "verify_online", "version": h["version"], "label": f"Poll system status until FortiOS {h['version']} is back", "status": "pending"})
    return out


def execute(u, p, a, confirm, upload=None):
    ok, code, msg = gate(u, p, a, confirm, upload)
    if not ok:
        N._log(p["id"], u["username"], f"FortiOS execute refused ({code}): {msg}"); return False, code, msg
    e = _exec_row(p["id"]); path = json.loads(e["path_json"])
    if e["source"] == "upload":
        path["hops"] = [{"version": path["target"], "image_id": "", "why": "Uploaded image."}]
        _uploads[p["id"]] = (re.sub(r"[^A-Za-z0-9_.\-]", "_", upload[0])[:120], upload[1])
    steps = _steps(path)
    if p["status"] == "approved":
        ex("UPDATE network_patch_plans SET status='in_progress', started_at=?, updated=? WHERE id=?", (now(), now(), p["id"]))
    _save(p["id"], p.get("org_id"), u["username"], status="running", current_step="preflight", steps_json=json.dumps(steps), evidence_json="{}", error="",
          path_json=json.dumps(path))
    N._log(p["id"], u["username"], f"FortiOS {e['direction']} {path['current']} -> {path['target']} started ({len(path['hops'])} hop(s), source {e['source']})")
    audit(u, f"network patching: plan #{p['id']} FortiOS {e['direction']} started")
    uu = {"username": u["username"]}
    if RUN_SYNC: _run(uu, p["id"])
    else:
        t = threading.Thread(target=_run_scoped, args=(uu, p["id"]), daemon=True, name=f"mmit-fgtupg-{p['id']}"); _threads[p["id"]] = t; t.start()
    return True, "", f"FortiOS {e['direction']} to {path['target']} {'finished' if RUN_SYNC else 'started'}"


def _run_scoped(u, pid):
    with ten.as_org_scope(None): _run(u, pid)


def _wait_online(dev, version):
    last = ""
    for _i in range(POLLS):
        if POLL_S: time.sleep(POLL_S)
        try:
            v = parse_status(dev.status())["version"]
            if FgtVer.maybe(v) == FgtVer.maybe(version): return v
            last = f"reports {v}"
        except FgtError as e: last = e.msg
    raise FgtError("not_recovered", f"device did not come back on FortiOS {version} ({last or 'no answer'})")


def _run(u, pid):
    p = q("SELECT * FROM network_patch_plans WHERE id=?", (pid,), one=True)
    a = q("SELECT * FROM assets WHERE id=?", (p["asset_id"],), one=True)
    e = _exec_row(pid); steps = json.loads(e["steps_json"]); path = json.loads(e["path_json"])
    upload = _uploads.pop(pid, None)
    evidence, cur = {}, None

    def persist(status="running", err=""):
        _save(pid, p.get("org_id"), u["username"], status=status, current_step=(cur or {}).get("kind", status), steps_json=json.dumps(steps),
              evidence_json=json.dumps(evidence), error=err)
    try:
        dev = Fgt(connection(a, e["vdom"], bool(e["tls_verify"])))
        for s in steps:
            cur = s; s["status"] = "running"; s["started"] = now(); persist()
            if s["kind"] == "preflight":
                r, _pth = live_checks(dev, p["target_version"], bool(e["ack_multihop"]), e["source"], with_backup=False)
                v = r["device"].get("version")
                if FgtVer.maybe(v) != FgtVer.maybe(path["current"]): raise FgtError("changed", f"device now runs {v}, pre-flight saw {path['current']}; run the pre-flight again")
                bad = [c for c in r["checks"] if c["blocking"] and not c["ok"] and c["name"] != "Upgrade path"]
                if bad: raise FgtError("preflight", "live pre-flight failed: " + "; ".join(f"{c['name']}: {c['detail']}" for c in bad))
                evidence["device"] = {k: r["device"].get(k) for k in ("hostname", "serial", "model", "version", "build")}
                evidence["ha"] = r["ha"]
                s["detail"] = f"running {v}; {r['ha'].get('detail')}"
            elif s["kind"] == "backup":
                evidence["backup"] = _backup_evidence(dev)
                s["detail"] = f"{evidence['backup']['bytes']} bytes · SHA-256 {evidence['backup']['sha256']} · {evidence['backup']['ts']}"
            elif s["kind"] == "upgrade":
                hop = next((h for h in path["hops"] if h["version"] == s["version"]), {"image_id": ""})
                if e["source"] == "upload":
                    if not upload: raise FgtError("no_image", "uploaded firmware image is no longer available; run execute again")
                    body = {"source": "upload", "filename": upload[0], "file_content": upload[1]}
                else:
                    body = {"source": "fortiguard", "filename": hop.get("image_id") or f"v{s['version']}"}
                dev.upgrade(body); upload = None if e["source"] == "upload" else upload
                s["detail"] = f"image load requested ({body['source']}{': ' + body['filename'] if body['source'] == 'fortiguard' else ''}); device reboots"
            elif s["kind"] == "verify_online":
                s["detail"] = f"back online on FortiOS {_wait_online(dev, s['version'])}"
            s["status"] = "ok"; s["finished"] = now(); persist()
            N._log(pid, u["username"], f"FortiOS step {s['kind']} {s['version']}: {s['detail']}")
        final = parse_status(dev.status())["version"]
        if FgtVer.maybe(final) != FgtVer.maybe(p["target_version"]): raise FgtError("verify", f"device runs {final}, expected {p['target_version']}")
        a2 = q("SELECT os_version FROM assets WHERE id=?", (a["id"],), one=True) or {}
        ex("UPDATE assets SET os_version=? WHERE id=?", (N._update_os_string(a2.get("os_version") or a.get("os_version"), p["target_version"]), a["id"]))
        ex("UPDATE network_patch_plans SET current_version=?, updated=? WHERE id=?", (p["target_version"], now(), pid))
        evidence["verified"] = {"version": final, "ts": now()}
        steps.append({"kind": "completed", "version": p["target_version"], "label": "Completed", "status": "ok", "detail": "verified; CMDB os_version updated", "finished": now()})
        cur = steps[-1]; persist("completed")
        N._log(pid, u["username"], f"FortiOS {e['direction']} completed and verified on {p['target_version']}; CMDB os_version updated. Tick the post-flight checks, then mark the plan completed.")
        audit(u, f"network patching: plan #{pid} FortiOS {e['direction']} completed ({p['target_version']})")
    except Exception as ex_:
        msg = ex_.msg if isinstance(ex_, FgtError) else _scrub(f"{type(ex_).__name__}: {ex_}")
        if cur and cur.get("status") == "running": cur["status"] = "failed"; cur["detail"] = msg
        steps.append({"kind": "failed", "version": "", "label": "Failed", "status": "failed", "detail": msg, "finished": now()})
        cur = steps[-1]; persist("failed", msg)
        N._log(pid, u["username"], f"FortiOS execution FAILED: {msg}")
        audit(u, f"network patching: plan #{pid} FortiOS execution failed")


# ---------------------------------------------------------------- page context + routes
def view_ctx(p, a):
    e = _exec_row(p["id"]) or {}
    path = json.loads(e["path_json"]) if e.get("path_json") and e["path_json"] != "{}" else plan_path(p.get("current_version") or "", p.get("target_version") or "", None)
    return {"exec": e, "path": path, "pre": json.loads(e.get("preflight_json") or "{}"), "steps": json.loads(e.get("steps_json") or "[]"),
            "evidence": json.loads(e.get("evidence_json") or "{}"), "confirm_word": CONFIRM.get(e.get("direction") or path["direction"], ""),
            "running": e.get("status") == "running"}


def _ctx(u, pid):
    require(u, *N.WRITE); p = N._plan(u, pid, write=True)
    a = q("SELECT * FROM assets WHERE id=?", (p["asset_id"],), one=True)
    ten.object_or_404(a)
    if not u.get("is_platform_admin"): ten.require_org_access(u, a.get("org_id"), write=True)
    return p, a


def _page(pid): return f"/netpatch/plans/{pid}/fortigate"


@router.get("/netpatch/plans/{pid}/fortigate", response_class=HTMLResponse)
def fortigate_page(request: Request, pid: int, msg: str = "", u=Depends(user)):
    require(u, *N.VIEW); p = N._plan(u, pid)
    if p.get("vendor") != VENDOR: raise HTTPException(404, "Not a FortiGate plan")
    a = q("SELECT * FROM assets WHERE id=?", (p["asset_id"],), one=True) or {"name": "(deleted asset)"}
    return render(request, "netpatch_fortigate.html", u, p=p, a=a, fx=view_ctx(p, a), msg=msg, can_write=N._can(u, N.WRITE),
                  exec_note=N.VENDOR_EXEC[VENDOR][1])


@router.post("/netpatch/plans/{pid}/fortigate/preflight")
async def preflight_route(request: Request, pid: int, u=Depends(user)):
    p, a = _ctx(u, pid)
    f = await request.form()
    if p.get("vendor") != VENDOR: return go(f"/netpatch/plans/{pid}", "Live FortiOS execution is only available for FortiGate plans")
    if p["status"] in ("completed", "rolled_back"): return go(_page(pid), "Plan is closed")
    src = f.get("source") if f.get("source") in SOURCES else "fortiguard"
    r = preflight(u, p, a, _vdom(f.get("vdom")), f.get("insecure_tls") != "1", f.get("ack_multihop") == "1", src)
    return go(_page(pid), "FortiOS pre-flight passed" if r["ok"] else "FortiOS pre-flight FAILED: " + (r["error"] or "; ".join(c["name"] + ": " + c["detail"] for c in r["checks"] if c["blocking"] and not c["ok"]))[:400])


@router.post("/netpatch/plans/{pid}/fortigate/execute")
async def execute_route(request: Request, pid: int, u=Depends(user)):
    p, a = _ctx(u, pid)
    f = await request.form()
    if p.get("vendor") != VENDOR: return go(f"/netpatch/plans/{pid}", "Live FortiOS execution is only available for FortiGate plans")
    upload = None
    img = f.get("firmware")
    if img is not None and hasattr(img, "read"):
        data = await img.read()
        if data: upload = (img.filename or "firmware.out", base64.b64encode(data).decode())
    ok, code, msg = execute(u, p, a, f.get("confirm") or "", upload)
    return go(_page(pid), msg if ok else f"Execute refused: {msg}")


@router.get("/netpatch/plans/{pid}/fortigate/exec.json")
def exec_json(pid: int, u=Depends(user)):
    require(u, *N.VIEW); p = N._plan(u, pid)
    e = _exec_row(p["id"]) or {}
    return JSONResponse({"plan": pid, "status": e.get("status") or "none", "current_step": e.get("current_step") or "", "direction": e.get("direction") or "",
                         "steps": json.loads(e.get("steps_json") or "[]"), "evidence": json.loads(e.get("evidence_json") or "{}"), "error": e.get("error") or ""},
                        headers={"Cache-Control": "no-store"})
