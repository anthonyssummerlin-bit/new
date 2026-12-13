#!/usr/bin/env python3
"""Live-verification harness for MMIT Network patching (/netpatch): pre-release lab checks for the Palo Alto PAN-OS / Panorama and
FortiGate (FortiOS) upgrade engines.

The harness imports and drives MMIT's REAL modules (app.p4.panos_upgrade and app.p4.fortigate_upgrade) through the same functions the
web app calls: the XML / REST clients, the read-only pre-flight, the execute gates, the background job runner, the recovery polling and
the version verification. Only the surrounding bookkeeping is throw-away: the script creates a private temporary MMIT database in a
temp directory (asset, encrypted API credential, plan), runs the real code against it and deletes the directory when it exits. Nothing
is read from or written to a production MMIT database.

Modes
  preflight  (default)  strictly read-only: version, HA, firmware inventory, disk / resources, config-backup reachability (FortiGate:
                        hashed only), upgrade path. Never downloads an image, installs, reboots or changes configuration.
  roundtrip             MUTATES the device. Requires --confirm-live-lab and --target. Records the starting version, moves the device
                        to --target, verifies it came back on --target, then moves it back to the recorded starting version and
                        verifies the restoration.

Secrets: the API key / token is read from an environment variable (default MMIT_VERIFY_TOKEN, or MMIT_VERIFY_PANO_KEY for
panos-panorama), is sent only in the X-PAN-KEY / Authorization: Bearer header by MMIT's clients and is redacted from every line this
script prints, from stderr and from the --json-out report. TLS verification is ON unless --insecure is given.

Exit codes: 0 pass (WARN allowed) | 1 verification failed (device untouched or restored) | 2 usage error or refused |
            3 roundtrip finished with the device NOT on its starting version (manual restore required)."""
import argparse
import base64
import hashlib
import ipaddress
import json
import logging
import os
import re
import shutil
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone

VERSION = "1.0"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PLACEHOLDER_SERIALS = ("", "unknown", "n/a", "na", "none", "null")
VENDORS = ("fortigate", "panos-panorama", "panos-solo")
DEFAULT_ENV = {"fortigate": "MMIT_VERIFY_TOKEN", "panos-solo": "MMIT_VERIFY_TOKEN", "panos-panorama": "MMIT_VERIFY_PANO_KEY"}
# Module-level scheme hook: "https" in real use. tests/test_netpatch_live_verify.py (or --scheme http) sets "http" to talk to a fake
# server on loopback. "http" is refused for any non-loopback host so a credential can never cross a network in clear text.
SCHEME = "https"
EXIT_OK, EXIT_FAIL, EXIT_USAGE, EXIT_STRANDED = 0, 1, 2, 3


# ------------------------------------------------------------------------------------------------ redaction / output

def is_panorama(info):
    """True when show system info describes a Panorama: model 'Panorama' (VM), an M-series appliance, or family pc / m."""
    info = info or {}
    model, family = str(info.get("model") or "").strip(), str(info.get("family") or "").strip().lower()
    return model.lower() == "panorama" or bool(re.fullmatch(r"M-\d+[A-Za-z]*", model)) or family in ("pc", "m")


class Redactor:
    PATTERNS = [(re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=\-]+"), r"\1***"), (re.compile(r"(?i)(x-pan-key['\"]?\s*[:=]\s*['\"]?)[^\s'\",&]+"), r"\1***"),
                (re.compile(r"(?i)\b(key|api_key|api_token|token|access_token)=[^&\s'\"]+"), r"\1=***")]

    def __init__(self): self.secrets, self.masks = [], {}

    def add(self, s):
        if s and len(s) >= 4 and s not in self.secrets: self.secrets.append(s); self.secrets.sort(key=len, reverse=True)

    def mask(self, serial):
        """Serial numbers are not secrets, but stay out of reports: only the last four characters are kept."""
        serial = str(serial or "")
        if serial.strip().lower() in PLACEHOLDER_SERIALS: return   # unlicensed PA-VMs report "unknown": masking it would garble every "unknown" in the output
        if len(serial) >= 6: self.masks[serial] = "*" * (len(serial) - 4) + serial[-4:]

    def __call__(self, text):
        text = str(text)
        for k, v in self.masks.items(): text = text.replace(k, v)
        for s in self.secrets: text = text.replace(s, "***")
        for rx, rep in self.PATTERNS: text = rx.sub(rep, text)
        return text


R = Redactor()


class _Stream:
    """Wraps stdout / stderr so nothing, including output from imported modules or logging, can print a secret."""
    def __init__(self, inner): self.inner = inner
    def write(self, s): return self.inner.write(R(s))
    def flush(self): self.inner.flush()
    def __getattr__(self, n): return getattr(self.inner, n)


def say(msg=""): print(msg, flush=True)


def die(msg, code=EXIT_USAGE):
    print("ERROR: " + R(msg), file=sys.stderr, flush=True)
    return code


# ------------------------------------------------------------------------------------------------ arguments
def parser():
    p = argparse.ArgumentParser(prog="netpatch_live_verify.py", description="Lab live-verification of MMIT's PAN-OS / Panorama and FortiGate upgrade engines.",
                                epilog="Read-only by default. --mode roundtrip changes the device and needs --confirm-live-lab.")
    p.add_argument("--vendor", required=True, choices=VENDORS, help="device family to verify")
    p.add_argument("--host", help="device address, host or host:port (panos-panorama: optional label only; the firewall itself is never contacted)")
    p.add_argument("--panorama-host", help="panos-panorama: the managing Panorama, host or host:port")
    p.add_argument("--target-serial", help="panos-panorama: serial number of the managed firewall to verify")
    p.add_argument("--api-key-env", metavar="ENV_VAR", help="environment variable that holds the API key / token (default MMIT_VERIFY_TOKEN; "
                                                             "MMIT_VERIFY_PANO_KEY for panos-panorama). The value is never printed or saved.")
    p.add_argument("--vdom", default="root", help="FortiGate VDOM (default root)")
    p.add_argument("--insecure", action="store_true", help="accept a self-signed lab certificate (TLS verification is ON by default)")
    p.add_argument("--mode", choices=("preflight", "roundtrip"), default="preflight", help="preflight = read-only (default); roundtrip = move to --target and back")
    p.add_argument("--target", help="target version (required for roundtrip; optional for preflight to check the upgrade path and image availability)")
    p.add_argument("--source", choices=("fortiguard", "upload"), default="fortiguard", help="FortiGate image source (default fortiguard)")
    p.add_argument("--firmware-file", metavar="PATH", help="FortiGate --source upload: the .out image for --target")
    p.add_argument("--rollback-firmware-file", metavar="PATH", help="FortiGate roundtrip with --source upload: the .out image for the starting version")
    p.add_argument("--confirm-live-lab", action="store_true", help="required for --mode roundtrip: confirms this is a lab device that may be upgraded, rebooted and downgraded")
    p.add_argument("--json-out", metavar="PATH", help="write a redacted JSON report")
    p.add_argument("--scheme", choices=("https", "http"), default=None, help="https (default); http only for a loopback fake server in tests")
    p.add_argument("--poll-seconds", type=float, default=None, help="override the job / reboot-recovery poll interval (tests use 0)")
    p.add_argument("--max-polls", type=int, default=None, help="override the job / recovery poll limit")
    return p


def split_host(h):
    h = (h or "").strip(); port = 443
    if h.startswith("["):
        host, _, rest = h[1:].partition("]")
        if rest.startswith(":"): port = rest[1:]
    elif h.count(":") == 1: host, port = h.split(":")
    else: host = h
    try: port = int(port)
    except (TypeError, ValueError): raise ValueError(f"invalid port in {h!r}")
    if not host or not re.fullmatch(r"[A-Za-z0-9._\-:]+", host) or not 0 < port < 65536: raise ValueError(f"invalid host {h!r}")
    return host, port


def is_loopback(host):
    if host.lower() == "localhost": return True
    try: return ipaddress.ip_address(host).is_loopback
    except ValueError: return False


def validate(a):
    """-> (error message | None). Pure argument checks; nothing is contacted."""
    if a.vendor == "panos-panorama":
        if not a.panorama_host: return "--panorama-host is required for --vendor panos-panorama"
        if not a.target_serial or not re.fullmatch(r"[A-Za-z0-9]{6,32}", a.target_serial): return "--target-serial (the managed firewall's serial) is required for --vendor panos-panorama"
    elif not a.host: return "--host is required"
    elif a.panorama_host or a.target_serial: return "--panorama-host / --target-serial apply only to --vendor panos-panorama"
    if a.vendor != "fortigate":
        if a.source != "fortiguard" or a.firmware_file or a.rollback_firmware_file or a.vdom != "root": return "--source / --firmware-file / --rollback-firmware-file / --vdom apply only to --vendor fortigate"
    if not re.fullmatch(r"[A-Za-z0-9_.\-]{1,31}", a.vdom or ""): return "invalid --vdom"
    for h in (a.host, a.panorama_host):
        if h:
            try: host, _ = split_host(h)
            except ValueError as e: return str(e)
            if (a.scheme or SCHEME) == "http" and not is_loopback(host): return "--scheme http is only allowed for a loopback host (127.0.0.1 / localhost / ::1)"
    if a.mode == "roundtrip":
        if not a.confirm_live_lab: return "REFUSED: --mode roundtrip upgrades, reboots and downgrades the device. Re-run with --confirm-live-lab only on a lab device you may change."
        if not a.target: return "--target is required for --mode roundtrip"
        if a.vendor == "fortigate" and a.source == "upload" and not (a.firmware_file and a.rollback_firmware_file):
            return "roundtrip with --source upload needs --firmware-file (image for --target) and --rollback-firmware-file (image for the starting version)"
    for f in (a.firmware_file, a.rollback_firmware_file):
        if f and not os.path.isfile(f): return f"firmware file not found: {os.path.basename(f)}"
    if a.target and not re.fullmatch(r"[A-Za-z0-9_.\- ,]{1,40}", a.target): return "invalid --target"
    return None


# ------------------------------------------------------------------------------------------------ report
class Report:
    def __init__(self, a):
        self.d = {"tool": "netpatch_live_verify", "tool_version": VERSION, "started": datetime.now(timezone.utc).isoformat(timespec="seconds"), "vendor": a.vendor,
                  "mode": a.mode, "scheme": a.scheme or SCHEME, "tls_verify": not a.insecure, "target": a.target or "", "source": a.source if a.vendor == "fortigate" else "",
                  "phases": [], "start_version": "", "final_version": "", "result": "", "exit_code": None}

    def phase(self, name, **kw): self.d["phases"].append({"name": name, **kw})

    def write(self, path):
        text = R(json.dumps(self.d, indent=2, sort_keys=True, default=str))
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f: f.write(text + "\n")


def mask_serial(s): R.mask(s); return R(s)


# ------------------------------------------------------------------------------------------------ MMIT bootstrap (private temp DB)
class Mmit:
    """Imports the real MMIT modules against a throw-away database in a temp directory (removed by close())."""
    def __init__(self, a, key):
        self.a, self.key = a, key
        self.tmp = tempfile.mkdtemp(prefix="mmit-verify-")
        os.environ.update(ITOPS_DB=os.path.join(self.tmp, "verify.db"), DATA_DIR=self.tmp, ITOPS_POLLER="0", ITOPS_SCANNER="0", ITOPS_RUNNER="0", ITOPS_P4="0")
        sys.path.insert(0, ROOT)
        logging.disable(logging.CRITICAL)
        import httpx  # noqa: F401  (the clients import it lazily)
        from app import main as app_main, scanner
        from app.db import ex, q
        from app.p4 import netpatch as N, panos_upgrade as PU, fortigate_upgrade as FU
        app_main._start()
        from app.db import now
        self.ex, self.q, self.N, self.PU, self.FU, self.scanner, self.now = ex, q, N, PU, FU, scanner, now
        self.u = {"username": "netpatch-verify", "is_platform_admin": 1, "is_admin": 1, "group_list": ["Admin", "Network"]}
        scheme = a.scheme or SCHEME
        FU.SCHEME = scheme
        if scheme == "http":
            import httpx as hx

            def loopback_transport(conn, params):          # same request MMIT's _http makes, in clear text, loopback only
                r = hx.post(f"http://{conn['host']}:{conn.get('port') or 443}/api/", data=params, headers={"X-PAN-KEY": conn.get("key") or ""}, timeout=60)
                if r.status_code >= 400 and r.text.lstrip().startswith("<response"): return r.text   # same as PU._http: PAN-OS XML errors ride on HTTP 4xx
                r.raise_for_status(); return r.text
            PU.TRANSPORT = loopback_transport
        if a.poll_seconds is not None: PU.POLL_S = PU.WAIT_S = FU.POLL_S = a.poll_seconds
        if a.max_polls is not None: PU.JOB_POLLS = PU.WAIT_POLLS = FU.POLLS = a.max_polls
        PU.RUN_SYNC = FU.RUN_SYNC = False

    def close(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    # ---- device clients (MMIT's own)
    def pan(self, host, port):
        return self.PU.Pan({"host": host, "port": port, "verify": not self.a.insecure, "key": self.key, "label": "device"})

    def fgt(self, host, port):
        return self.FU.Fgt({"host": host, "port": port, "token": self.key, "vdom": self.a.vdom, "verify": not self.a.insecure, "label": "device"})

    def asset(self, name, typ, vendor, model, version, serial, ip, host, port, secret_key):
        aid = self.ex("INSERT INTO assets(name,type,vendor,model,os_version,serial,ip) VALUES(?,?,?,?,?,?,?)", (name, typ, vendor, model, version, serial, ip))
        if host:
            self.ex("INSERT INTO device_creds(asset_id,method,vendor,host,port,creds_enc,verify_tls,enabled) VALUES(?,?,?,?,?,?,?,?)",
                    (aid, "api", "api", host, port, self.scanner._enc({secret_key: self.key}), 0 if self.a.insecure else 1, 1))
        return aid

    def set_cmdb_version(self, aid, os_string): self.ex("UPDATE assets SET os_version=? WHERE id=?", (os_string, aid))

    def new_plan(self, aid, target):
        """Plan -> approved with every pre-flight checklist item attested (the operator attestation is --confirm-live-lab for roundtrip)."""
        N = self.N
        pid, st, why = N.create_plan(self.u, aid, target)
        if st != "planned": return None, f"plan blocked by MMIT guardrail: {why}"
        p = self.q("SELECT * FROM network_patch_plans WHERE id=?", (pid,), one=True)
        ok, msg = N.transition(self.u, p, "approve")
        if not ok: return None, msg
        pre, _ = N.checklist(p["vendor"])
        self.ex("UPDATE network_patch_plans SET preflight_json=?, updated=? WHERE id=?", (json.dumps({k: True for k, _t in pre}), self.now(), pid))
        return pid, ""

    def plan_row(self, pid): return self.q("SELECT * FROM network_patch_plans WHERE id=?", (pid,), one=True)
    def asset_row(self, aid): return self.q("SELECT * FROM assets WHERE id=?", (aid,), one=True)


# ------------------------------------------------------------------------------------------------ one device under test
class Target:
    """Vendor-specific glue around MMIT's modules. Every method calls real MMIT code."""
    def __init__(self, m, a):
        self.m, self.a = m, a
        self.vendor = a.vendor
        self.mod = m.FU if a.vendor == "fortigate" else m.PU
        self.VerCls = m.FU.FgtVer if a.vendor == "fortigate" else m.PU.PanVer
        self.aid = None
        self.panorama_aid = None
        self.upload_cache = {}

    # ---- live reads (MMIT clients)
    def probe(self):
        """-> dict(version, hostname, serial, model) from the device itself."""
        m, a = self.m, self.a
        try:
            if self.vendor == "fortigate":
                st = m.FU.parse_status(self._fgt().status())
                return {"version": st["version"], "hostname": st["hostname"], "serial": st["serial"], "model": st["model"], "build": st["build"]}
            if self.vendor == "panos-solo":
                host, port = split_host(a.host); di = m.PU.sysinfo(m.pan(host, port).op(m.PU.C_INFO))
            else:
                host, port = split_host(a.panorama_host); di = m.PU.sysinfo(m.pan(host, port).op(m.PU.C_INFO, target=a.target_serial))
            return {"version": di["sw-version"], "hostname": di["hostname"], "serial": di["serial"], "model": di["model"], "family": di["family"]}
        except (m.PU.PanError, m.FU.FgtError) as e:
            raise ProbeError(e.msg)

    def _fgt(self):
        host, port = split_host(self.a.host); return self.m.fgt(host, port)

    def panorama_info(self):
        host, port = split_host(self.a.panorama_host)
        try: return self.m.PU.sysinfo(self.m.pan(host, port).op(self.m.PU.C_INFO))
        except self.m.PU.PanError as e: raise ProbeError("Panorama: " + e.msg)

    # ---- CMDB seed (throw-away DB)
    def seed(self, version, info=None):
        m, a = self.m, self.a
        osv = ("FortiOS v" if self.vendor == "fortigate" else "PAN-OS ") + version
        if self.vendor == "fortigate":
            host, port = split_host(a.host)
            self.aid = m.asset("verify-fortigate", "Firewall", "Fortinet", "FortiGate", osv, "", "198.51.100.10", host, port, "api_token")
        elif self.vendor == "panos-solo" and is_panorama(info):
            # --host is a Panorama (VM or M-series): seed it as Panorama so MMIT applies the Panorama rules (managed firewalls must
            # stay at or below the target, Panorama hop advisories) instead of treating it as a standalone firewall.
            host, port = split_host(a.host)
            self.aid = m.asset("verify-panorama", "Management", "Palo Alto Networks", "Panorama", osv, "", "198.51.100.20", host, port, "api_key")
        elif self.vendor == "panos-solo":
            host, port = split_host(a.host)
            self.aid = m.asset("verify-firewall", "Firewall", "Palo Alto Networks", "PA-VM", osv, "", "198.51.100.10", host, port, "api_key")
        else:
            pi = self.panorama_info(); host, port = split_host(a.panorama_host)
            R.mask(pi["serial"])
            self.panorama_aid = m.asset("verify-panorama", "Management", "Palo Alto Networks", "Panorama", "PAN-OS " + pi["sw-version"], pi["serial"], "198.51.100.20", host, port, "api_key")
            self.aid = m.asset("verify-firewall", "Firewall", "Palo Alto Networks", "PA-VM", osv, a.target_serial, "198.51.100.10", None, 0, "api_key")   # no credential: never contacted directly
            self.panorama_version = pi["sw-version"]

    def refresh_cmdb(self):
        """CMDB os_version follows what the device really runs, so each plan starts from the truth."""
        live = self.probe()["version"]
        self.m.set_cmdb_version(self.aid, ("FortiOS v" if self.vendor == "fortigate" else "PAN-OS ") + live)
        return live

    # ---- MMIT pre-flight / execute
    def preflight(self, pid, source, ack=False):
        m, a = self.m, self.a
        p, asset = m.plan_row(pid), m.asset_row(self.aid)
        if self.vendor == "fortigate": return m.FU.preflight(m.u, p, asset, a.vdom, not a.insecure, ack, source)
        return m.PU.preflight(m.u, p, asset, "auto")

    def execute(self, pid, source, upload=None):
        m = self.m
        p, asset = m.plan_row(pid), m.asset_row(self.aid)
        e = self.mod._exec_row(pid)
        word = self.mod.CONFIRM.get(e["direction"] or "", "")
        if self.vendor == "fortigate": return m.FU.execute(m.u, p, asset, word, upload)
        return m.PU.execute(m.u, p, asset, word, "auto")

    def wait(self, pid, say_step):
        """Follow MMIT's background worker thread, printing each step as the real runner records it."""
        t = self.mod._threads.get(pid); seen = {}
        while True:
            e = self.mod._exec_row(pid) or {}
            for i, s in enumerate(json.loads(e.get("steps_json") or "[]")):
                key = (s.get("status"), s.get("detail"))
                if seen.get(i) != key and s.get("status") in ("ok", "failed", "skipped"):
                    seen[i] = key; say_step(i + 1, s)
            if not t or not t.is_alive(): break
            t.join(0.3)
        e = self.mod._exec_row(pid) or {}
        for i, s in enumerate(json.loads(e.get("steps_json") or "[]")):
            if seen.get(i) != (s.get("status"), s.get("detail")) and s.get("status") in ("ok", "failed", "skipped"): say_step(i + 1, s)
        return e

    def upload_for(self, path):
        if not path: return None
        with open(path, "rb") as f: data = f.read()
        return (os.path.basename(path), base64.b64encode(data).decode())

    def same(self, a, b): return self.VerCls.maybe(a) is not None and self.VerCls.maybe(a) == self.VerCls.maybe(b)


class ProbeError(Exception): pass


# ------------------------------------------------------------------------------------------------ result handling
def normalize(res, skip_path):
    rows = []
    if res.get("error"): rows.append(("FAIL", "Pre-flight", res["error"]))
    for c in res.get("checks", []):
        if skip_path and c["name"] == "Upgrade path": rows.append(("SKIP", c["name"], "no --target given: upgrade path and image availability not checked")); continue
        rows.append(("PASS" if c["ok"] else ("FAIL" if c.get("blocking", True) else "WARN"), c["name"], c["detail"]))
    return rows


def overall(rows): return "FAIL" if any(r[0] == "FAIL" for r in rows) else "WARN" if any(r[0] == "WARN" for r in rows) else "PASS"


def show(rows, indent="  "):
    for st, name, detail in rows: say(f"{indent}[{st:4}] {name}: {detail}")


def guidance(rows, a):
    txt = " ".join(r[2] for r in rows)
    if a.vendor == "fortigate" and a.source == "fortiguard" and ("unlicensed" in txt or "offers no firmware" in txt or "HTTP 403" in txt):
        say("  GUIDANCE: this FortiGate cannot list FortiGuard firmware (unlicensed, no FortiCare, FortiGuard unreachable or the API admin lacks permission).")
        say("            Download the .out image from the Fortinet support site and re-run with --source upload (--firmware-file <image.out>),")
        say("            or upgrade through FortiManager when the FortiGate is FortiManager-managed.")


def run_preflight(t, a, rep, source, target, label="Pre-flight"):
    """Real MMIT pre-flight. -> (overall, rows, plan id)."""
    live = t.probe()
    t.m.set_cmdb_version(t.aid, ("FortiOS v" if t.vendor == "fortigate" else "PAN-OS ") + live["version"])
    skip_path = not target
    pid, why = t.m.new_plan(t.aid, target or live["version"])
    if pid is None:
        rows = [("FAIL", "Plan", why)]
        return "FAIL", rows, None
    res = t.preflight(pid, source)
    rows = normalize(res, skip_path)
    return overall(rows), rows, pid


# ------------------------------------------------------------------------------------------------ modes
def mode_preflight(t, a, rep):
    start = t.probe()
    rep.d["start_version"] = start["version"]
    say(f"Device: {start['hostname'] or '?'} · {start['model'] or '?'} · serial {mask_serial(start['serial'])} · version {start['version'] or '?'}")
    say(f"Mode: preflight (read-only) · vendor {a.vendor}" + (f" · target {a.target}" if a.target else " · no --target (path check skipped)"))
    if a.vendor == "fortigate" and a.source == "upload":
        if a.firmware_file:
            with open(a.firmware_file, "rb") as f: data = f.read()
            say(f"Upload image: {os.path.basename(a.firmware_file)} · {len(data)} bytes · SHA-256 {hashlib.sha256(data).hexdigest()} (read locally, not sent in preflight)")
        else: say("Upload source selected: no image file given (not needed for the read-only pre-flight).")
    t.seed(start["version"], start)
    if a.vendor == "panos-panorama": say(f"Panorama {t.panorama_version}: the firewall is checked and (roundtrip) upgraded only through it; its own API is never contacted.")
    status, rows, pid = run_preflight(t, a, rep, a.source, a.target)
    show(rows); guidance(rows, a)
    rep.phase("preflight", result=status, checks=[{"status": s, "name": n, "detail": d} for s, n, d in rows])
    rep.d["final_version"] = t.probe()["version"]
    if not t.same(rep.d["final_version"], start["version"]): say("WARNING: the device version changed during a read-only run."); status = "FAIL"
    say(f"RESULT: {status}" + ("  (read-only: nothing on the device was changed)" if status != "FAIL" else ""))
    rep.d["result"] = status
    return EXIT_FAIL if status == "FAIL" else EXIT_OK


def step_printer(prefix):
    def p(n, s): say(f"    {prefix}step {n:>2} [{s['status']:7}] {s.get('label') or s.get('kind')}" + (f" - {s['detail']}" if s.get("detail") else ""))
    return p


def move(t, a, rep, name, target, source, upload):
    """One real MMIT move (preflight -> gated execute -> background runner -> live verify). -> (ok, detail)."""
    say(f"\n== {name} ({target}) ==")
    live = t.refresh_cmdb()
    pid, why = t.m.new_plan(t.aid, target)
    if pid is None: say(f"  [FAIL] Plan: {why}"); rep.phase(name, result="FAIL", error=why); return False, why
    res = t.preflight(pid, source)
    rows = normalize(res, False); show(rows); guidance(rows, a)
    if overall(rows) == "FAIL":
        rep.phase(name, result="FAIL", stage="preflight", checks=[{"status": s, "name": n, "detail": d} for s, n, d in rows])
        return False, "pre-flight failed; nothing was changed"
    ok, code, msg = t.execute(pid, source, upload)
    if not ok:
        say(f"  [FAIL] Execute refused ({code}): {msg}"); rep.phase(name, result="FAIL", stage="gate", error=msg); return False, f"execute refused: {msg}"
    say(f"  {msg}")
    e = t.wait(pid, step_printer(""))
    steps = [{"kind": s.get("kind"), "version": s.get("version"), "status": s.get("status"), "detail": s.get("detail", "")} for s in json.loads(e.get("steps_json") or "[]")]
    if e.get("status") != "completed":
        say(f"  [FAIL] MMIT execution {e.get('status')}: {e.get('error')}")
        rep.phase(name, result="FAIL", stage="execute", steps=steps, error=e.get("error"))
        return False, e.get("error") or "execution failed"
    now_v = t.probe()["version"]
    good = t.same(now_v, target)
    say(f"  [{'PASS' if good else 'FAIL'}] Verified on the device: reports {now_v} (expected {target})")
    rep.phase(name, result="PASS" if good else "FAIL", stage="verify", steps=steps, device_version=now_v)
    return good, "" if good else f"device reports {now_v}, expected {target}"


def mode_roundtrip(t, a, rep):
    start = t.probe(); sv = start["version"]
    rep.d["start_version"] = sv
    say(f"Device: {start['hostname'] or '?'} · {start['model'] or '?'} · serial {mask_serial(start['serial'])} · starting version {sv}")
    say(f"Mode: ROUNDTRIP (changes the device; --confirm-live-lab given) · vendor {a.vendor} · {sv} -> {a.target} -> {sv}")
    if t.same(sv, a.target): return die(f"the device already runs {a.target}; choose a different --target", EXIT_USAGE)
    t.seed(sv, start)
    if a.vendor == "panos-panorama": say(f"Panorama {t.panorama_version}: all actions go through it; the firewall's own API is never contacted.")
    src = a.source
    up_fwd, up_back = (t.upload_for(a.firmware_file), t.upload_for(a.rollback_firmware_file)) if src == "upload" else (None, None)
    # read-only gate first: refuse to touch anything if the plain pre-flight fails
    status, rows, _pid = run_preflight(t, a, rep, src, a.target)
    say("\n== Pre-flight (read-only) =="); show(rows); guidance(rows, a)
    rep.phase("preflight", result=status, checks=[{"status": s, "name": n, "detail": d} for s, n, d in rows])
    if status == "FAIL":
        say("RESULT: FAIL (pre-flight did not pass; the device was not changed)"); rep.d["result"] = "FAIL"; rep.d["final_version"] = t.probe()["version"]; return EXIT_FAIL
    ok1, why1 = move(t, a, rep, "Step 1: move to target", a.target, src, up_fwd)
    cur = t.probe()["version"]
    if not ok1 and t.same(cur, sv):
        say(f"\nRESULT: FAIL ({why1}). The device still runs its starting version {sv}; no restore needed."); rep.d["result"] = "FAIL"; rep.d["final_version"] = cur; return EXIT_FAIL
    if not ok1: say(f"\nStep 1 did not finish cleanly ({why1}); the device reports {cur}. Attempting the automatic restore to {sv}.")
    ok2, why2 = move(t, a, rep, "Step 2: restore the starting version", sv, src, up_back)
    final = t.probe()["version"]; rep.d["final_version"] = final
    restored = t.same(final, sv)
    say(f"\n[{'PASS' if restored else 'FAIL'}] Restoration check: device reports {final}; starting version was {sv}")
    if not restored:
        say(f"RESULT: FAIL - MANUAL RESTORE REQUIRED: the device is on {final}, not its starting version {sv}.")
        rep.d["result"] = "STRANDED"; return EXIT_STRANDED
    if ok1 and ok2: say("RESULT: PASS (upgraded, verified, restored, verified)"); rep.d["result"] = "PASS"; return EXIT_OK
    say(f"RESULT: FAIL ({why1 or why2}); the device was restored to {sv}"); rep.d["result"] = "FAIL"; return EXIT_FAIL


# ------------------------------------------------------------------------------------------------ entry point
def main(argv=None):
    a = parser().parse_args(argv)
    err = validate(a)
    if err: return die(err)
    env = a.api_key_env or DEFAULT_ENV[a.vendor]
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", env): return die("invalid --api-key-env name")
    key = os.environ.get(env, "")
    if not key: return die(f"environment variable {env} is empty or not set (it must hold the API key / token; the value is never printed)")
    R.add(key); R.mask(a.target_serial); sys.stdout, sys.stderr = _Stream(sys.stdout), _Stream(sys.stderr)
    rep = Report(a); code = EXIT_FAIL; m = None
    try:
        m = Mmit(a, key)
        t = Target(m, a)
        code = mode_roundtrip(t, a, rep) if a.mode == "roundtrip" else mode_preflight(t, a, rep)
    except ProbeError as e:
        code = die("device did not answer as expected: " + str(e), EXIT_FAIL); rep.d["result"] = "FAIL"; rep.d["error"] = str(e)
    except Exception as e:                                              # never a traceback (it could echo request details)
        code = die(f"{type(e).__name__}: {e}", EXIT_FAIL); rep.d["result"] = "ERROR"; rep.d["error"] = f"{type(e).__name__}: {e}"
    finally:
        if m: m.close()
        rep.d["exit_code"] = code; rep.d["finished"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
        if a.json_out:
            try: rep.write(a.json_out); say(f"Report written: {a.json_out} (redacted)")
            except OSError as e: print("ERROR: could not write --json-out: " + R(e), file=sys.stderr)
    return code


if __name__ == "__main__":
    sys.exit(main())
