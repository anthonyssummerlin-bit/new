"""Palo Alto PAN-OS / Panorama upgrade and downgrade execution for Network patching (/netpatch).

Hop planner (pure), management-mode guardrails and an XML API runner, ported from the PAAT OS-upgrade wizard:

* Versions are parsed into tuples (11.1.6-h32 > 11.1.6-h7 > 11.1.6; 11.1.10 > 11.1.6). Never string-compared.
* Upgrade path: same feature release = download + install + reboot. Another feature release needs that release's base image
  (x.y.0) DOWNLOADED first (it does not have to be installed). Feature releases are stepped one at a time (10.2 -> 11.0 -> 11.1
  -> 11.2): each intermediate release gets its base downloaded, a stepping-stone release installed and a reboot. PAN-OS 10.1+ also
  offers "skip software version upgrade"; MMIT deliberately uses the conservative path.
* Downgrade: same feature release = download + install + reboot. Across feature releases it steps down one release at a time and is
  flagged: load the config saved for that release (or review config compatibility) - features added later are removed.

Management modes:
* solo      - a standalone firewall: its own XML API (https://<host>/api/).
* managed   - a firewall managed by a Panorama in the CMDB: NEVER its own API (direct_blocked). Everything goes through the Panorama
              (reads with target=<serial>; Panorama software deployment = request batch software download / upload-install /
              request batch reboot). Panorama must already run >= the target (Panorama first).
* panorama  - Panorama itself: its own API. A downgrade below any managed firewall's version is refused (downgrade firewalls first).

Execution (POST /netpatch/plans/{id}/execute) is gated: plan approved / in progress, Panorama guardrail passes, every pre-flight
checklist item ticked, a successful read-only dry-run pre-flight for the same target, typed confirmation (UPGRADE / DOWNGRADE),
CSRF + Network/admin role + organization write scope. Steps persist in network_patch_exec so the plan page shows live progress:
preflight -> download_base -> download_target -> install -> reboot -> verify_online -> completed / failed. On a verified finish the
CMDB asset's os_version is updated. API keys come from the device's saved API credential (Monitoring > device credentials,
encrypted at rest); they are sent only in the X-PAN-KEY header and are never written to logs, audit lines, the DB or pages."""
import json, os, re, threading, time
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from functools import total_ordering
from fastapi import APIRouter, Request, Depends, Form
from fastapi.responses import JSONResponse
from ..db import q, ex, now
from ..main import user, require, audit
from ..main_p2 import go
from . import netpatch as N
from . import tenancy as ten

router = APIRouter()
SCHEMA = """
CREATE TABLE IF NOT EXISTS network_patch_exec(id INTEGER PRIMARY KEY, plan_id INTEGER UNIQUE, org_id INTEGER, mode TEXT, route TEXT,
  direction TEXT, target_version TEXT, status TEXT DEFAULT 'none', current_step TEXT DEFAULT '', preflight_json TEXT DEFAULT '{}',
  hops_json TEXT DEFAULT '{}', steps_json TEXT DEFAULT '[]', error TEXT DEFAULT '', created TEXT, updated TEXT, who TEXT);
"""
PAN_VENDORS = ("panorama", "panos")
CONFIRM = {"upgrade": "UPGRADE", "downgrade": "DOWNGRADE"}
STEP_KINDS = ("preflight", "download_base", "download_target", "install", "reboot", "verify_online", "completed", "failed")

# Test / lab hooks. TRANSPORT(conn, params) -> response XML text replaces the HTTPS call (unit tests use a fake PAN-OS).
TRANSPORT = None
RUN_SYNC = os.environ.get("MMIT_PANUPG_SYNC") == "1"
POLL_S, JOB_POLLS = 10.0, 360          # job poll interval / limit (1 h)
WAIT_S, WAIT_POLLS = 30.0, 80          # reboot recovery poll interval / limit (40 min)
_threads = {}


# ---------------------------------------------------------------- versions (pure)
_VER_RE = re.compile(r"^\s*(\d+)\.(\d+)\.(\d+)(?:-([a-z])(\d+))?(?:[-.].*)?\s*$", re.I)
KNOWN_TRAINS = ("8.1", "9.0", "9.1", "10.0", "10.1", "10.2", "11.0", "11.1", "11.2", "12.1")   # PAN-OS feature releases (no 11.3 / 12.0)


@total_ordering
@dataclass(frozen=True)
class PanVer:
    major: int
    minor: int
    maint: int
    suffix: str = ""
    n: int = 0

    @classmethod
    def parse(cls, s):
        m = _VER_RE.match(str(s or ""))
        if not m: raise ValueError(f"not a PAN-OS version: {s!r}")
        return cls(int(m[1]), int(m[2]), int(m[3]), (m[4] or "").lower(), int(m[5] or 0))

    @classmethod
    def maybe(cls, s):
        try: return cls.parse(s)
        except ValueError: return None

    def key(self): return (self.major, self.minor, self.maint, {"": 1, "h": 2}.get(self.suffix, 0), self.n)
    def __lt__(self, o): return self.key() < o.key()
    def __eq__(self, o): return isinstance(o, PanVer) and self.key() == o.key()
    def __hash__(self): return hash(self.key())
    @property
    def train(self): return f"{self.major}.{self.minor}"
    @property
    def tkey(self): return (self.major, self.minor)
    @property
    def base(self): return f"{self.major}.{self.minor}.0"
    @property
    def is_base(self): return self.maint == 0 and not self.suffix
    def __str__(self): return f"{self.major}.{self.minor}.{self.maint}" + (f"-{self.suffix}{self.n}" if self.suffix else "")


def _tk(t): a, b = t.split("."); return (int(a), int(b))


def plan_hops(current, target, kind="firewall", available=None):
    """Ordered step plan. available: optional [{'version', 'downloaded'}] from request system software info (then intermediate
    feature releases are the ones the device offers, missing base images are errors and already-downloaded images are skipped).
    -> {'direction', 'current', 'target', 'steps': [{'kind', 'action', 'version', 'why', 'skip'}], 'errors', 'warnings', 'advisories'}"""
    out = {"direction": "none", "current": str(current or ""), "target": str(target or ""), "steps": [], "errors": [], "warnings": [], "advisories": []}
    cur, tgt = PanVer.maybe(current), PanVer.maybe(target)
    if cur is None or tgt is None:
        out["errors"].append(f"Cannot read the PAN-OS versions (current {current or '?'}, target {target or '?'})."); return out
    out["current"], out["target"] = str(cur), str(tgt)
    avail = {}
    for a in available or []:
        v = PanVer.maybe(a.get("version"))
        if v is not None: avail[v] = avail.get(v, False) or bool(a.get("downloaded"))
    if tgt == cur:
        out["errors"].append(f"{tgt} is already running."); return out
    down = tgt < cur
    out["direction"] = "downgrade" if down else "upgrade"
    if avail and tgt not in avail:
        out["errors"].append(f"{tgt} is not in the device's list of available versions; run the software check again (support license / update server).")
    trains = sorted({_tk(t) for t in KNOWN_TRAINS} if not avail else {v.tkey for v in avail})
    lo, hi = min(cur.tkey, tgt.tkey), max(cur.tkey, tgt.tkey)
    mids = [t for t in trains if lo < t < hi]
    if down: mids = list(reversed(mids))
    steps = []

    def stone(t):
        if not avail: return PanVer(t[0], t[1], 0)
        inn = sorted(v for v in avail if v.tkey == t and v.suffix in ("", "h"))
        return inn[-1] if inn else PanVer(t[0], t[1], 0)

    for t in mids:
        base, st = PanVer(t[0], t[1], 0), stone(t)
        if avail and base not in avail:
            out["errors"].append(f"Base image {base} for the intermediate {base.train} feature release is not offered by the device."); continue
        steps.append({"kind": "download_base", "action": "download", "version": str(base), "why": f"Base image for {base.train}; required before any {base.train} release can be installed."})
        if st != base:
            steps.append({"kind": "download_target", "action": "download", "version": str(st), "why": f"Stepping-stone {base.train} release."})
        steps.append({"kind": "install", "action": "install", "version": str(st), "why": f"Step through {base.train} (feature releases are changed one at a time)."})
        steps.append({"kind": "reboot", "action": "reboot", "version": str(st), "why": f"Reboot onto {st}, then verify it is back online."})
    if tgt.tkey != cur.tkey and not tgt.is_base:
        if avail and PanVer.parse(tgt.base) not in avail:
            out["errors"].append(f"Base image {tgt.base} is not offered by the device; it must be downloaded before {tgt}.")
        else:
            steps.append({"kind": "download_base", "action": "download", "version": tgt.base,
                          "why": f"Base image for {tgt.train}; must be downloaded (not installed) before {tgt}."})
    steps.append({"kind": "download_target", "action": "download", "version": str(tgt), "why": "Target image."})
    steps.append({"kind": "install", "action": "install", "version": str(tgt), "why": ("Downgrade" if down else "Install") + f" to {tgt}."})
    steps.append({"kind": "reboot", "action": "reboot", "version": str(tgt), "why": f"Reboot onto {tgt}, then verify it is back online."})
    for s in steps:
        s["skip"] = bool(s["action"] == "download" and avail.get(PanVer.parse(s["version"])))
        if s["skip"]: s["why"] += " (already downloaded; skipped)"
    out["steps"] = steps
    if mids:
        out["warnings"].append(f"Multi-release jump {cur.train} -> {tgt.train}: {len(mids)} intermediate feature release(s) "
                               f"({', '.join(f'{t[0]}.{t[1]}' for t in mids)}), one reboot each. Plan a longer window.")
    if down:
        out["warnings"].append("Downgrade: the config backup taken before this plan is the safety net. Check the downgrade notes for the target release.")
        if tgt.tkey != cur.tkey:
            out["warnings"].append(f"Downgrade across feature releases ({cur.train} -> {tgt.train}): features and settings added after {tgt.train} are removed. "
                                   f"Load the config saved for {tgt.train} (the device keeps an autosave from before the last upgrade) or review config compatibility first.")
    out["advisories"] = advisories(kind, str(cur), str(tgt), out["direction"])
    return out


def advisories(kind, current, target, direction="upgrade", mode="", ha_enabled=None):
    cur, tgt = PanVer.maybe(current), PanVer.maybe(target)
    a = ["Dynamic Updates: install the latest Applications and Threats content (and Antivirus / WildFire where licensed) before the OS; "
         "the target release notes list the minimum content version."]
    if cur and tgt and cur.tkey != tgt.tkey:
        a.append(f"Base image rule: {tgt.base} must be downloaded (not installed) before any other {tgt.train} release can be installed.")
    a.append("Disk space: request system software info / show system disk-space; delete old images if /opt/panrepo is short.")
    if kind == "panorama":
        if tgt and tgt >= PanVer(12, 1, 2) and (not cur or cur < PanVer(12, 1, 2)):
            a.append("Panorama 12.1.2 and later need a 224 GB system disk: migrate the system disk BEFORE upgrading (shrinking back is not supported) "
                     "and check CPU / memory against the 12.1 sizing for the Panorama mode.")
        a.append("Panorama first: upgrade Panorama, then its Log Collectors, then managed firewalls (HA passive peer first). Panorama must run an "
                 "equal or higher PAN-OS version than every device it manages.")
        if direction == "downgrade":
            a.append("Panorama downgrade: downgrade every managed firewall to the target (or lower) first; Panorama may never sit below a managed firewall.")
    else:
        a.append("HA pair: suspend and upgrade the passive / secondary peer first, reboot, verify it is functional and config is synchronized, "
                 "fail over, then upgrade the former active peer." + (" (HA is enabled on this firewall.)" if ha_enabled else ""))
        if mode == "managed":
            a.append("Panorama-managed firewall: upgraded only through its Panorama (target serial / Device Deployment); Panorama must already run >= the target.")
    return a


# ---------------------------------------------------------------- XML API client
class PanError(Exception):
    def __init__(self, code, msg):
        super().__init__(msg); self.code, self.msg = code, msg


def _scrub(s, key):
    s = str(s or "")
    if key: s = s.replace(key, "***")
    return re.sub(r"(?i)(key=)[^&\s]+", r"\1***", s)[:400]


def _http(conn, params):
    import httpx
    r = httpx.post(f"https://{conn['host']}:{conn.get('port') or 443}/api/", data=params, headers={"X-PAN-KEY": conn.get("key") or ""},
                   verify=bool(conn.get("verify")), timeout=60)
    if r.status_code >= 400 and r.text.lstrip().startswith("<response"):
        return r.text   # PAN-OS sends XML errors with HTTP 4xx (e.g. 403 "User not authorized"): let Pan.op report the device's message
    r.raise_for_status(); return r.text


class Pan:
    def __init__(self, conn): self.c = conn

    def op(self, cmd, target=None):
        params = {"type": "op", "cmd": cmd}
        if target: params["target"] = target
        try: text = (TRANSPORT or _http)(self.c, params)
        except PanError: raise
        except Exception as e: raise PanError("unreachable", f"{self.c.get('label') or 'device'}: " + _scrub(e, self.c.get("key")))
        try: root = ET.fromstring(text)
        except ET.ParseError: raise PanError("bad_response", "response is not XML")
        if root.get("status") != "success":
            msg = " ".join(t.strip() for t in root.itertext() if t.strip())
            raise PanError("api_error", _scrub(msg or "request failed", self.c.get("key")))
        return root


def _t(el, path, d=""):
    x = el.find(path) if el is not None else None
    return (x.text or "").strip() if x is not None and x.text else d


def sysinfo(root):
    s = root.find("./result/system")
    return {k: _t(s, k) for k in ("hostname", "serial", "sw-version", "model", "family", "app-version", "threat-version", "ip-address")}


def ha_state(root):
    g = root.find("./result/group")
    en = _t(root, "./result/enabled") == "yes"
    return {"enabled": en, "local": _t(g, "./local-info/state"), "peer": _t(g, "./peer-info/state")}


def sw_list(root):
    out = []
    for e in root.iter("entry"):
        v = _t(e, "version")
        if v: out.append({"version": v, "downloaded": _t(e, "downloaded") == "yes", "current": _t(e, "current") == "yes", "filename": _t(e, "filename")})
    return out


def job_id(root):
    j = _t(root, "./result/job")
    if not j: raise PanError("no_job", " ".join(t.strip() for t in root.itertext() if t.strip())[:200] or "no job id returned")
    return j


def job(root):
    j = root.find("./result/job")
    return {"status": _t(j, "status"), "result": _t(j, "result"), "progress": _t(j, "progress"),
            "details": " ".join(t.strip() for t in (j.find("details").itertext() if j is not None and j.find("details") is not None else []) if t.strip())[:300]}


def devices(root):
    return [{k: _t(e, k) for k in ("serial", "hostname", "ip-address", "sw-version", "family", "connected", "model")} for e in root.iter("entry") if _t(e, "serial")]


C_INFO = "<show><system><info></info></system></show>"
C_HA = "<show><high-availability><state></state></high-availability></show>"
C_DISK = "<show><system><disk-space></disk-space></system></show>"
C_SWCHECK = "<request><system><software><check></check></software></system></request>"
C_SWINFO = "<request><system><software><info></info></software></system></request>"
C_DEVICES = "<show><devices><all></all></devices></show>"
C_RESTART = "<request><restart><system></system></restart></request>"


def C_JOB(j): return f"<show><jobs><id>{int(j)}</id></jobs></show>"


REBOOT_DENIED_HINT = (" The API admin can install but not reboot: on PAN-OS a custom admin role needs a CLI role (e.g. 'panorama-admin' on Panorama,"
                      " 'deviceadmin' on a firewall) or a superuser admin for 'request restart system'; Operations in the web UI role alone is not enough.")


def reboot_denied_hint(e):
    """A 403 'not authorized' on the reboot step gets an actionable hint (seen live on Panorama 11.2 with an XML-API-only custom role)."""
    if "not authorized" in str(e.msg).lower() and "CLI role" not in str(e.msg): return PanError(e.code, str(e.msg) + REBOOT_DENIED_HINT)
    return e


class DirectDriver:
    """Solo firewall or Panorama: its own XML API."""
    def __init__(self, pan): self.p = pan
    def label(self): return "own XML API"
    def info(self): return sysinfo(self.p.op(C_INFO))
    def download(self, v): return job_id(self.p.op(f"<request><system><software><download><version>{v}</version></download></software></system></request>"))
    def install(self, v): return job_id(self.p.op(f"<request><system><software><install><version>{v}</version></install></software></system></request>"))
    def reboot(self, v):
        try: self.p.op(C_RESTART)
        except PanError as e: raise reboot_denied_hint(e)
    def job(self, j): return job(self.p.op(C_JOB(j)))


class PanoramaDriver:
    """Managed firewall through its Panorama: reads with target=<serial>, actions via Panorama software deployment (batch)."""
    def __init__(self, pano, serial, family):
        self.p, self.serial, self.family = pano, serial, family or "vm"
    def label(self): return f"via Panorama (target serial {self.serial})"
    def info(self): return sysinfo(self.p.op(C_INFO, target=self.serial))
    def _f(self, v): return f"PanOS_{self.family}-{v}"
    def _try(self, cmds):
        last = None
        for c in cmds:
            try: return self.p.op(c)
            except PanError as e: last = e
        raise last
    def download(self, v):
        return job_id(self._try([f"<request><batch><software><download><file>{self._f(v)}</file></download></software></batch></request>",
                                 f"<request><batch><software><download><version>{v}</version></download></software></batch></request>"]))
    def install(self, v):
        s, f = self.serial, self._f(v)
        return job_id(self._try([f"<request><batch><software><upload-install><devices>{s}</devices><file>{f}</file></upload-install></software></batch></request>",
                                 f"<request><batch><software><upload-install><file>{f}</file><devices><member>{s}</member></devices></upload-install></software></batch></request>"]))
    def reboot(self, v):
        self._try([f"<request><batch><reboot><devices>{self.serial}</devices></reboot></batch></request>",
                   f"<request><batch><reboot><devices><member>{self.serial}</member></devices></reboot></batch></request>"])
    def job(self, j): return job(self.p.op(C_JOB(j)))


# ---------------------------------------------------------------- CMDB / credentials / mode
def mode_for(asset):
    v = N.detect_vendor(asset)
    if v == "panorama": return "panorama", None
    if v == "panos":
        m = N.manager_for(asset)
        return ("managed", m) if m else ("solo", None)
    return "", None


def connection(asset):
    """Saved API credential for the device (Monitoring > device credentials, encrypted). Key never leaves this dict."""
    dc = q("SELECT * FROM device_creds WHERE asset_id=? AND enabled=1 AND method='api'", (asset["id"],), one=True)
    if not dc: raise PanError("no_credential", f"No API credential saved for {asset.get('name')}: add an API device credential (Monitoring) with its API key.")
    from .. import scanner
    cr = scanner._dec(dc["creds_enc"]) or {}
    key = cr.get("api_key") or cr.get("key") or cr.get("token") or cr.get("secret")
    if not key: raise PanError("no_credential", f"The API credential for {asset.get('name')} has no API key.")
    return {"host": dc.get("host") or asset.get("ip"), "port": dc.get("port") or 443, "verify": bool(dc.get("verify_tls")), "key": key, "label": asset.get("name")}


def _exec_row(pid): return q("SELECT * FROM network_patch_exec WHERE plan_id=?", (pid,), one=True)


def _save(pid, org_id, who, **kw):
    kw["updated"] = now()
    if _exec_row(pid):
        ex(f"UPDATE network_patch_exec SET {', '.join(k + '=?' for k in kw)} WHERE plan_id=?", tuple(list(kw.values()) + [pid]))
    else:
        kw.update(plan_id=pid, org_id=org_id, created=now(), who=who)
        ex(f"INSERT INTO network_patch_exec({', '.join(kw)}) VALUES({','.join('?' * len(kw))})", tuple(kw.values()))


def _find_member(devs, asset):
    for d in devs:
        if asset.get("serial") and d["serial"] == asset["serial"]: return d
    for d in devs:
        if (d["hostname"] and d["hostname"].lower() == str(asset.get("name") or "").lower()) or (asset.get("ip") and d["ip-address"] == asset.get("ip")): return d
    return None


# ---------------------------------------------------------------- pre-flight (read-only)
def preflight(u, p, a, route="auto"):
    """Read-only dry run: never downloads, installs or reboots. -> result dict (also persisted + audited)."""
    who, pid, target = u["username"], p["id"], p["target_version"]
    mode, mgr = mode_for(a)
    res = {"ts": now(), "mode": mode, "route": route, "target": target, "checks": [], "device": {}, "panorama": {}, "ok": False, "error": ""}

    def chk(name, ok, detail, blocking=True): res["checks"].append({"name": name, "ok": bool(ok), "detail": detail, "blocking": blocking})
    try:
        if p.get("vendor") not in PAN_VENDORS or not mode: raise PanError("unsupported", "Live execution is only available for Palo Alto PAN-OS firewalls and Panorama.")
        if mode == "managed" and route == "direct":
            raise PanError("direct_blocked", f"direct_blocked: {a['name']} is managed by Panorama {mgr['name']}; it must be upgraded through its managing Panorama, never on its own API.")
        avail, kind = None, ("panorama" if mode == "panorama" else "firewall")
        if mode == "managed":
            pano = Pan(connection(mgr))
            pi = sysinfo(pano.op(C_INFO)); res["panorama"] = {"name": mgr["name"], "version": pi["sw-version"], "hostname": pi["hostname"]}
            chk("Panorama reachable", True, f"Panorama {mgr['name']} on {pi['sw-version']}")
            pv = PanVer.maybe(pi["sw-version"]); tv = PanVer.maybe(target)
            chk("Panorama first", pv is not None and tv is not None and pv >= tv,
                f"Panorama {pi['sw-version']} {'>=' if pv and tv and pv >= tv else '<'} target {target}" + ("" if pv and tv and pv >= tv else ": upgrade Panorama first"))
            m = _find_member(devices(pano.op(C_DEVICES)), a)
            if not m: raise PanError("not_managed", f"Panorama {mgr['name']} does not list {a['name']} (serial / hostname / IP) in show devices all.")
            chk("Firewall connected to Panorama", m["connected"] == "yes", f"serial {m['serial']} connected={m['connected'] or '?'}")
            res["device"].update(serial=m["serial"], family=m["family"])
            di = sysinfo(pano.op(C_INFO, target=m["serial"])); ha = ha_state(pano.op(C_HA, target=m["serial"]))
            try:
                avail = [x for x in sw_list(pano.op("<request><batch><software><info></info></software></batch></request>"))
                         if not x["filename"] or x["filename"].startswith(f"PanOS_{m['family'] or 'vm'}-")] or None
            except PanError: avail = None
        else:
            dev = Pan(connection(a))
            di = sysinfo(dev.op(C_INFO)); ha = ha_state(dev.op(C_HA)) if mode == "solo" else {"enabled": False, "local": "", "peer": ""}
            try: dev.op(C_SWCHECK)
            except PanError as e: chk("Software check (update server)", False, e.msg, blocking=False)
            try: avail = sw_list(dev.op(C_SWINFO)) or None
            except PanError as e:
                avail = None
                chk("Software list (request system software info)", False, e.msg.rstrip(". ") + ". The path is planned from known PAN-OS trains, not the device's own list.", blocking=False)
            try:
                disk = " ".join(dev.op(C_DISK).itertext())
                full = [ln for ln in disk.splitlines() if re.search(r"\b(9[5-9]|100)%", ln)]
                chk("Disk space", not full, "partitions at 95%+: " + "; ".join(x.strip() for x in full[:3]) if full else "no partition at 95% or more", blocking=False)
            except PanError: pass
            if mode == "panorama":
                devs = devices(dev.op(C_DEVICES)); tv = PanVer.maybe(target)
                above = [d for d in devs if PanVer.maybe(d["sw-version"]) and tv and PanVer.parse(d["sw-version"]) > tv]
                chk("Panorama stays >= managed firewalls", not above,
                    ("managed firewall(s) above the target: " + ", ".join(f"{d['hostname']} {d['sw-version']}" for d in above) + "; downgrade them first") if above
                    else f"{len(devs)} managed device(s) at or below {target}")
            res["device"].update(serial=di["serial"], family=di["family"])
        res["device"].update(hostname=di["hostname"], version=di["sw-version"], model=di["model"], content=di["app-version"], ha=ha)
        chk("Device reachable / version read", bool(di["sw-version"]), f"{di['hostname'] or a['name']} runs {di['sw-version'] or '?'} (content {di['app-version'] or '?'})")
        chk("Content installed", bool(di["app-version"]) and di["app-version"] not in ("0", "0-0"), f"Apps+Threats {di['app-version'] or 'none'}: install the latest before the OS", blocking=False)
        if ha["enabled"]:
            chk("HA state", ha["local"] != "active", f"local {ha['local']} / peer {ha['peer']}: " + ("upgrade the passive peer first; fail over before this one" if ha["local"] == "active" else "passive / secondary peer: OK to go first"), blocking=False)
        hops = plan_hops(di["sw-version"], target, kind, avail)
        hops["advisories"] = advisories(kind, di["sw-version"], target, hops["direction"], mode, ha["enabled"])
        chk("Upgrade path", not hops["errors"], "; ".join(hops["errors"]) or f"{hops['direction']}: {len([s for s in hops['steps'] if not s['skip']])} step(s)")
        res["ok"] = all(c["ok"] for c in res["checks"] if c["blocking"])
        res["direction"] = hops["direction"]; res["current"] = di["sw-version"]
        _save(pid, p.get("org_id"), who, mode=mode, route=route, direction=hops["direction"], target_version=target, status="preflight_ok" if res["ok"] else "preflight_failed",
              current_step="", preflight_json=json.dumps(res), hops_json=json.dumps(hops), error="")
    except PanError as e:
        res["error"], res["code"] = e.msg, e.code
        _save(pid, p.get("org_id"), who, mode=mode, route=route, target_version=target, status="preflight_failed", preflight_json=json.dumps(res), error=e.msg)
    N._log(pid, who, f"PAN-OS dry-run pre-flight ({mode or '?'}, route {route}): " + ("OK" if res["ok"] else "FAILED " + (res["error"] or "; ".join(c["name"] for c in res["checks"] if c["blocking"] and not c["ok"]))))
    audit(u, f"network patching: plan #{pid} PAN-OS pre-flight {'ok' if res['ok'] else 'failed'}")
    return res


# ---------------------------------------------------------------- execute (gated)
def gate(u, p, a, confirm, route="auto"):
    """-> (ok, code, message). Every gate in order; nothing contacts the device."""
    if p.get("vendor") not in PAN_VENDORS: return False, "unsupported", "Live execution is only available for Palo Alto PAN-OS and Panorama (other vendors: runbook only)."
    mode, mgr = mode_for(a)
    if mode == "managed" and route == "direct":
        return False, "direct_blocked", f"direct_blocked: {a['name']} is managed by Panorama {mgr['name']}; upgrade it through its managing Panorama."
    if p["status"] not in ("approved", "in_progress"): return False, "not_approved", f"Plan is {p['status']}; it must be approved first."
    okg, why = N.guardrail(a, p["target_version"])
    if not okg: return False, "guardrail", why
    pre, _post = N.checklist(p.get("vendor"))
    done = json.loads(p.get("preflight_json") or "{}")
    miss = [t for k, t in pre if not done.get(k)]
    if miss: return False, "checklist", f"{len(miss)} pre-flight checklist item(s) not ticked."
    e = _exec_row(p["id"])
    if e and e["status"] in ("running", "queued"): return False, "running", "An execution is already running for this plan."
    if not e or e["status"] != "preflight_ok" or e["target_version"] != p["target_version"]:
        return False, "no_preflight", "Run the read-only dry-run pre-flight (passing, for this target) first."
    if (e.get("route") or "auto") != route: return False, "no_preflight", "The dry-run pre-flight was run for another route; run it again."
    word = CONFIRM.get(e["direction"] or "", "")
    if not word or (confirm or "").strip() != word: return False, "confirm", f"Type {word or 'the confirmation word'} to confirm the {e['direction'] or ''}."
    return True, "", ""


def _steps(hops):
    out = [{"kind": "preflight", "version": hops["current"], "label": f"Pre-flight: confirm the device still runs {hops['current']}", "status": "pending"}]
    for s in hops["steps"]:
        out.append({"kind": s["kind"], "version": s["version"], "label": f"{s['action'].title()} {s['version']}" + (" (already downloaded)" if s["skip"] else ""),
                    "status": "skipped" if s["skip"] else "pending"})
        if s["action"] == "reboot":
            out.append({"kind": "verify_online", "version": s["version"], "label": f"Wait for recovery and verify sw-version {s['version']}", "status": "pending"})
    return out


def execute(u, p, a, confirm, route="auto"):
    ok, code, msg = gate(u, p, a, confirm, route)
    if not ok:
        N._log(p["id"], u["username"], f"PAN-OS execute refused ({code}): {msg}"); return False, code, msg
    e = _exec_row(p["id"]); hops = json.loads(e["hops_json"]); steps = _steps(hops)
    if p["status"] == "approved":
        ex("UPDATE network_patch_plans SET status='in_progress', started_at=?, updated=? WHERE id=?", (now(), now(), p["id"]))
    _save(p["id"], p.get("org_id"), u["username"], status="running", current_step="preflight", steps_json=json.dumps(steps), error="")
    N._log(p["id"], u["username"], f"PAN-OS {e['direction']} {hops['current']} -> {hops['target']} started ({e['mode']}, {len(steps)} steps)")
    audit(u, f"network patching: plan #{p['id']} PAN-OS {e['direction']} started")
    uu = {"username": u["username"]}
    if RUN_SYNC: _run(uu, p["id"])
    else:
        t = threading.Thread(target=_run_scoped, args=(uu, p["id"]), daemon=True, name=f"mmit-panupg-{p['id']}"); _threads[p["id"]] = t; t.start()
    return True, "", f"PAN-OS {e['direction']} to {hops['target']} {'finished' if RUN_SYNC else 'started'}"


def _run_scoped(u, pid):
    with ten.as_org_scope(None): _run(u, pid)


def _driver(a, mode):
    if mode == "managed":
        _m, mgr = mode_for(a)
        if not mgr: raise PanError("not_managed", "Managing Panorama not found any more.")
        pano = Pan(connection(mgr))
        pi = sysinfo(pano.op(C_INFO))
        return PanoramaDriver(pano, None, None), pi, mgr
    return DirectDriver(Pan(connection(a))), None, None


_INSTALL_OK_RE = re.compile(r"installation of version \S+ successfully completed", re.I)


def install_succeeded(j):
    """Real PAN-OS / Panorama quirk (seen live on Panorama 11.2.16-h3, job type SWInstall): the install job can finish with result FAIL
    while its details say 'Software installation of version X successfully completed. Please reboot to switch to the new version.'
    That is a finished install, not a failure; the reboot + verify_online steps still prove the device really runs the target."""
    return j.get("status") == "FIN" and bool(_INSTALL_OK_RE.search(j.get("details") or ""))


def _wait_job(drv, jid, step):
    step["job"] = jid
    for _i in range(JOB_POLLS):
        j = drv.job(jid)
        if j["status"] == "FIN":
            if j["result"] == "OK" or install_succeeded(j): return
            raise PanError("job_failed", f"job {jid} {j['result']}: {j['details']}")
        if POLL_S: time.sleep(POLL_S)
    raise PanError("job_timeout", f"job {jid} still running after the poll limit")


def _wait_online(drv, version):
    last = ""
    for _i in range(WAIT_POLLS):
        try:
            v = drv.info()["sw-version"]
            if PanVer.maybe(v) == PanVer.maybe(version): return v
            last = f"reports {v}"
        except PanError as e: last = e.msg
        if WAIT_S: time.sleep(WAIT_S)
    raise PanError("not_recovered", f"device did not come back on {version} ({last})")


def _run(u, pid):
    p = q("SELECT * FROM network_patch_plans WHERE id=?", (pid,), one=True)
    a = q("SELECT * FROM assets WHERE id=?", (p["asset_id"],), one=True)
    e = _exec_row(pid); steps = json.loads(e["steps_json"]); hops = json.loads(e["hops_json"])
    pf = json.loads(e["preflight_json"] or "{}")
    cur = None

    def persist(status="running", err=""):
        _save(pid, p.get("org_id"), u["username"], status=status, current_step=(cur or {}).get("kind", status), steps_json=json.dumps(steps), error=err)
    try:
        drv, pi, mgr = _driver(a, e["mode"])
        for s in steps:
            if s["status"] == "skipped": continue
            cur = s; s["status"] = "running"; s["started"] = now(); persist()
            if s["kind"] == "preflight":
                if e["mode"] == "managed":
                    tv, pv = PanVer.parse(p["target_version"]), PanVer.maybe(pi["sw-version"])
                    if pv is None or pv < tv: raise PanError("guardrail", f"Panorama {mgr['name']} runs {pi['sw-version'] or '?'} < target {tv}; upgrade Panorama first.")
                    drv.serial, drv.family = pf["device"]["serial"], pf["device"].get("family") or "vm"
                v = drv.info()["sw-version"]
                if PanVer.maybe(v) != PanVer.maybe(hops["current"]): raise PanError("changed", f"device now runs {v}, pre-flight saw {hops['current']}; run the pre-flight again")
                s["detail"] = f"running {v}; route {drv.label()}"
            elif s["kind"] in ("download_base", "download_target"):
                _wait_job(drv, drv.download(s["version"]), s); s["detail"] = f"downloaded {s['version']} (job {s['job']})"
            elif s["kind"] == "install":
                _wait_job(drv, drv.install(s["version"]), s); s["detail"] = f"installed {s['version']} (job {s['job']})"
            elif s["kind"] == "reboot":
                drv.reboot(s["version"]); s["detail"] = "reboot requested"
            elif s["kind"] == "verify_online":
                s["detail"] = f"back online on {_wait_online(drv, s['version'])}"
            s["status"] = "ok"; s["finished"] = now(); persist()
            N._log(pid, u["username"], f"PAN-OS step {s['kind']} {s['version']}: {s['detail']}")
        a2 = q("SELECT os_version FROM assets WHERE id=?", (a["id"],), one=True) or {}
        ex("UPDATE assets SET os_version=? WHERE id=?", (N._update_os_string(a2.get("os_version") or a.get("os_version"), p["target_version"]), a["id"]))
        ex("UPDATE network_patch_plans SET current_version=?, updated=? WHERE id=?", (p["target_version"], now(), pid))
        steps.append({"kind": "completed", "version": p["target_version"], "label": "Completed", "status": "ok", "detail": "verified; CMDB os_version updated", "finished": now()})
        cur = steps[-1]; persist("completed")
        N._log(pid, u["username"], f"PAN-OS {e['direction']} completed and verified on {p['target_version']}; CMDB os_version updated. Tick the post-flight checks, then mark the plan completed.")
        audit(u, f"network patching: plan #{pid} PAN-OS {e['direction']} completed ({p['target_version']})")
    except Exception as ex_:
        msg = ex_.msg if isinstance(ex_, PanError) else _scrub(f"{type(ex_).__name__}: {ex_}", None)
        if cur: cur["status"] = "failed"; cur["detail"] = msg
        steps.append({"kind": "failed", "version": "", "label": "Failed", "status": "failed", "detail": msg, "finished": now()})
        cur = steps[-1]; persist("failed", msg)
        N._log(pid, u["username"], f"PAN-OS execution FAILED: {msg}")
        audit(u, f"network patching: plan #{pid} PAN-OS execution failed")


# ---------------------------------------------------------------- runbook section (pure)
PRE_CLI = ["show system info", "show high-availability state", "show system disk-space", "request system software check", "request system software info",
           "show jobs all", "check pending-changes", "show session info", "show routing route", "show vpn ipsec-sa", "show interface all",
           "request content upgrade check", "save config to pre-upgrade.xml",
           "scp export configuration from running-config.xml to <user>@<backup-host>:<path>", "scp export device-state to <user>@<backup-host>:<path>"]
POST_CLI = ["show system info   (sw-version = target)", "show high-availability state   (peers in sync, same version)", "show routing route",
            "show vpn ipsec-sa", "show session info", "show jobs all", "request system software info"]


def runbook_section(plan, asset, manager=None, hops=None):
    vendor = plan.get("vendor")
    kind = "panorama" if vendor == "panorama" else "firewall"
    mode = "panorama" if kind == "panorama" else ("managed" if manager else "solo")
    hops = hops or plan_hops(plan.get("current_version") or "", plan.get("target_version") or "", kind)
    L = ["", "PAN-OS execution path:"]
    if mode == "solo": L.append("  Standalone firewall: MMIT can run this plan on the firewall's own XML API (Execute on the plan page) after the gates pass.")
    elif mode == "managed": L.append(f"  Panorama-managed firewall: upgraded ONLY through Panorama {manager.get('name')} (target serial / Device Deployment). "
                                     "Direct firewall API execution is refused (direct_blocked). Panorama must already run >= the target.")
    else: L.append("  Panorama: its own XML API. Never downgraded below a managed firewall's version (downgrade firewalls first).")
    L += ["", f"Computed {hops['direction']} path {hops['current'] or '?'} -> {hops['target'] or '?'}:"]
    if hops["errors"]: L += [f"  ! {x}" for x in hops["errors"]]
    L += [f"  {i}. {s['action']} {s['version']} - {s['why']}" for i, s in enumerate(hops["steps"], 1)]
    L += [f"  ! {w}" for w in hops["warnings"]]
    L += ["", "Advisories:"] + [f"  - {x}" for x in advisories(kind, hops["current"], hops["target"], hops["direction"], mode)]
    L += ["", "HA sequence (firewall pairs):", "  1. request high-availability state suspend   (on the passive / secondary peer)",
          "  2. Download + install the target on that peer; request restart system", "  3. request high-availability state functional; verify config sync",
          "  4. Fail over (suspend the active peer), upgrade the former active the same way, then set it functional"]
    if kind == "panorama":
        L += ["", "Panorama order: Panorama -> Log Collectors -> managed firewalls (HA passive first). Verify: show devices connected; show log-collector all"]
    L += ["", "Pre-flight CLI (copy / paste):"] + [f"  > {c}" for c in PRE_CLI]
    L += ["", "Upgrade CLI (per step above):", "  > request system software download version <version>", "  > show jobs id <job-id>",
          "  > request system software install version <version>", "  > request restart system"]
    if mode == "managed": L.append("  Through Panorama: Panorama > Device Deployment > Software: download, then Install with the firewall selected (reboot after install).")
    L += ["", "Post-flight CLI:"] + [f"  > {c}" for c in POST_CLI]
    return "\n".join(L)


# ---------------------------------------------------------------- page context + routes
def view_ctx(p, a):
    if p.get("vendor") not in PAN_VENDORS: return None
    mode, mgr = mode_for(a)
    e = _exec_row(p["id"]) or {}
    kind = "panorama" if mode == "panorama" else "firewall"
    hops = json.loads(e["hops_json"]) if e.get("hops_json") and e["hops_json"] != "{}" else plan_hops(p.get("current_version") or "", p.get("target_version") or "", kind)
    if not e.get("hops_json") or e["hops_json"] == "{}": hops["advisories"] = advisories(kind, hops["current"], hops["target"], hops["direction"], mode)
    return {"mode": mode, "manager": mgr, "exec": e, "hops": hops, "pre": json.loads(e.get("preflight_json") or "{}"), "steps": json.loads(e.get("steps_json") or "[]"),
            "confirm_word": CONFIRM.get(e.get("direction") or hops["direction"], ""), "running": e.get("status") == "running"}


def _ctx(u, pid):
    require(u, *N.WRITE); p = N._plan(u, pid, write=True)
    a = q("SELECT * FROM assets WHERE id=?", (p["asset_id"],), one=True)
    ten.object_or_404(a)
    if not u.get("is_platform_admin"): ten.require_org_access(u, a.get("org_id"), write=True)
    return p, a


@router.post("/netpatch/plans/{pid}/preflight")
def preflight_route(pid: int, u=Depends(user), route: str = Form("auto")):
    p, a = _ctx(u, pid); route = route if route in ("auto", "direct", "panorama") else "auto"
    if p["status"] in ("completed", "rolled_back"): return go(f"/netpatch/plans/{pid}", "Plan is closed")
    r = preflight(u, p, a, route)
    return go(f"/netpatch/plans/{pid}", "Dry-run pre-flight passed" if r["ok"] else "Dry-run pre-flight FAILED: " + (r["error"] or "; ".join(c["name"] + ": " + c["detail"] for c in r["checks"] if c["blocking"] and not c["ok"]))[:400])


@router.post("/netpatch/plans/{pid}/execute")
def execute_route(pid: int, u=Depends(user), confirm: str = Form(""), route: str = Form("auto")):
    p, a = _ctx(u, pid); route = route if route in ("auto", "direct", "panorama") else "auto"
    ok, code, msg = execute(u, p, a, confirm, route)
    return go(f"/netpatch/plans/{pid}", msg if ok else f"Execute refused: {msg}")


@router.get("/netpatch/plans/{pid}/exec.json")
def exec_json(pid: int, u=Depends(user)):
    require(u, *N.VIEW); p = N._plan(u, pid)
    e = _exec_row(p["id"]) or {}
    return JSONResponse({"plan": pid, "status": e.get("status") or "none", "current_step": e.get("current_step") or "", "mode": e.get("mode") or "",
                         "direction": e.get("direction") or "", "steps": json.loads(e.get("steps_json") or "[]"), "error": e.get("error") or ""},
                        headers={"Cache-Control": "no-store"})
