#!/usr/bin/env python3
"""Matt's Master IT Tool server agent - zero dependencies (Python 3.6+ stdlib). Linux and Windows.
Usage:  python3 mmit_agent.py --server https://itops --enroll <enrollment token> --key-file /etc/mmit-agent/agent.key   (first run: enrolls, saves key)
        python3 mmit_agent.py --server https://itops --key-file /etc/mmit-agent/agent.key [--interval 60] [--once] [--insecure]
        python3 mmit_agent.py --server https://itops --token <legacy per-asset token>
Install as a service on Linux: see README (systemd unit)."""
VERSION = "2.4.2"
CAPS = ["agent_update"]   # 2.4.0: click-only self-update job (SHA-256 verified, atomic replace)
import argparse, glob, hashlib, json, os, platform, re, shutil, socket, ssl, subprocess, sys, time, urllib.request, urllib.error

def _os_release(path="/etc/os-release"):
    """/etc/os-release as a dict. platform.freedesktop_os_release() is Python 3.10+; RHEL / Rocky / Alma 9 run the
    agent on the system Python 3.9 (and RHEL 8 on 3.6), so fall back to parsing the file ourselves."""
    try:
        return platform.freedesktop_os_release()
    except Exception:
        pass
    r = {}
    for f in (path, "/usr/lib/os-release"):
        try:
            with open(f) as fh:
                for line in fh:
                    line = line.strip()
                    if not line or line.startswith("#") or "=" not in line:
                        continue
                    k, v = line.split("=", 1)
                    v = v.strip()
                    if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
                        v = v[1:-1]
                    r[k.strip()] = v
            if r:
                return r
        except OSError:
            continue
    raise OSError("no os-release file")

def _os_name():
    """Distro name for the asset's OS field (e.g. 'Fedora Linux 45 (Server Edition) · kernel 6.x'), not the libc build string."""
    try:
        if platform.system() == "Linux":
            r = _os_release()
            return f"{r.get('PRETTY_NAME') or r.get('NAME')} · kernel {platform.release()}"[:80]
    except Exception:
        pass
    return platform.platform()

def cpu_percent():
    if os.path.exists("/proc/stat"):
        def snap():
            v = list(map(int, open("/proc/stat").readline().split()[1:])); return sum(v), v[3] + (v[4] if len(v) > 4 else 0)
        t1, i1 = snap(); time.sleep(1); t2, i2 = snap()
        return round(100 * (1 - (i2 - i1) / max(1, t2 - t1)), 1)
    if platform.system() == "Windows":
        out = os.popen("wmic cpu get loadpercentage /value").read()
        for l in out.splitlines():
            if "=" in l and l.split("=")[1].strip(): return float(l.split("=")[1])
    return None

def mem_percent():
    if os.path.exists("/proc/meminfo"):
        m = {l.split(":")[0]: int(l.split()[1]) for l in open("/proc/meminfo")}
        return round(100 * (1 - m.get("MemAvailable", m["MemFree"]) / m["MemTotal"]), 1)
    if platform.system() == "Windows":
        import ctypes
        class MS(ctypes.Structure): _fields_ = [("l", ctypes.c_ulong), ("load", ctypes.c_ulong)] + [(n, ctypes.c_ulonglong) for n in "abcdefg"]
        s = MS(); s.l = ctypes.sizeof(MS); ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(s)); return float(s.load)
    return None

def disk_percent():
    d = shutil.disk_usage("C:\\" if platform.system() == "Windows" else "/"); return round(100 * d.used / d.total, 1)

def uptime():
    if os.path.exists("/proc/uptime"):
        s = int(float(open("/proc/uptime").read().split()[0])); return f"{s//86400}d {s%86400//3600}h {s%3600//60}m"
    return None

# Certificate monitoring (2.1.0): public X.509 certificate files only. Never opens *.key files or names containing "key"
# (e.g. letsencrypt privkey.pem), sends only the first BEGIN CERTIFICATE block of each file, and never scans the network.
CERT_DEFAULT_GLOBS = ("/etc/letsencrypt/live/*/cert.pem", "/etc/nginx/ssl/*.crt", "/etc/nginx/certs/*.crt", "/etc/apache2/ssl/*.crt",
                      "/etc/httpd/ssl/*.crt", "/etc/mmit-agent/certs/*.crt", "/etc/mmit-agent/certs/*.pem")
CERT_EXT = (".crt", ".pem", ".cer")
PEM_RE = re.compile(r"-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+?-----END CERTIFICATE-----")

def cert_paths(path_file):
    pats = list(CERT_DEFAULT_GLOBS)
    try: pats += [l.strip() for l in open(path_file) if l.strip().startswith("/")]
    except OSError: pass
    out = []
    for pat in pats:
        for p in sorted(glob.glob(pat))[:50]:
            b = os.path.basename(p).lower()
            if not b.endswith(CERT_EXT) or "key" in b or not os.path.isfile(p): continue
            if p not in out: out.append(p)
    return out[:50]

def read_certs(path_file):
    out = []
    for p in cert_paths(path_file):
        try:
            if os.path.getsize(p) > 262144: continue
            with open(p, "r", errors="replace") as f: txt = f.read()
        except OSError: continue
        m = PEM_RE.search(txt)
        if m: out.append({"path": p, "pem": m.group(0)})
    return out

# ---------------------------------------------------------------- 2.2.0: OS details, software inventory, pending updates, job queue
# Inventory is sent on startup, every INV_EVERY check-ins (~hourly at --interval 60) and when MMIT asks (refresh job / no inventory yet),
# so the 60-second heartbeat stays tiny. Everything here is read-only except patch_apply, which only runs through the optional
# root helper (mmit-agent-patch.path/.service, installed with MMIT_ENABLE_PATCHING=1); the agent itself never gets root.
INV_EVERY = 60
PATCH_DIR_NAME = "patch"
PATCH_UNIT = "/etc/systemd/system/mmit-agent-patch.path"

def _env():
    home = os.environ.get("STATE_DIRECTORY") or os.environ.get("HOME") or "/tmp"
    if not os.access(home, os.W_OK): home = "/tmp"
    return dict(os.environ, HOME=home, XDG_CACHE_HOME=os.environ.get("CACHE_DIRECTORY") or home, LC_ALL="C", LANG="C")

def _run(cmd, timeout=300):
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout, env=_env(), universal_newlines=True)
        return p.returncode, p.stdout, p.stderr
    except FileNotFoundError: return 127, "", "not found: " + cmd[0]
    except subprocess.TimeoutExpired: return 124, "", "timed out after %ss" % timeout

def os_details():
    d = {"family": "linux", "kernel": platform.release(), "arch": platform.machine()}
    try:
        r = _os_release(); d.update(name=r.get("PRETTY_NAME") or r.get("NAME"), version=r.get("VERSION_ID", ""), id=r.get("ID", ""))
    except Exception: d.update(name=platform.platform(), version="", id="")
    return d

def _has(c): return shutil.which(c) is not None

def packages():
    if _has("dpkg-query"):
        rc, out, _ = _run(["dpkg-query", "-W", "-f", "${Package}\t${Version}\t${Architecture}\t${Maintainer}\t${db:Status-Abbrev}\n"], 120)
        rows = [l.split("\t") for l in out.splitlines()]
        return [{"name": r[0], "version": r[1], "arch": r[2], "publisher": r[3][:120]} for r in rows if len(r) >= 5 and r[4].startswith("ii")]
    if _has("rpm"):
        rc, out, _ = _run(["rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\t%{VENDOR}\n"], 120)
        return [{"name": r[0], "version": r[1], "arch": r[2], "publisher": ("" if r[3] == "(none)" else r[3])[:120]} for r in (l.split("\t") for l in out.splitlines()) if len(r) >= 4]
    return []

APT_INST = re.compile(r"^Inst (\S+) (?:\[([^\]]*)\] )?\((\S+) ([^\[)]*?)(?: \[[^\]]*\])?\)")
def parse_apt_sim(out):
    res = []
    for l in out.splitlines():
        m = APT_INST.match(l)
        if m: res.append({"name": m.group(1), "current": m.group(2) or "", "available": m.group(3), "security": "-security" in m.group(4), "source": m.group(4).strip()})
    return res

def _nevra_name(s):
    s = re.sub(r"\.(x86_64|aarch64|i686|noarch|ppc64le|s390x|src)$", "", s.strip()); p = s.rsplit("-", 2)
    return p[0] if len(p) == 3 else s

ARCHES = ("x86_64", "aarch64", "i686", "i386", "noarch", "ppc64le", "s390x", "src", "armv7hl")

def _split_arch(na):
    """'openssl-libs.x86_64' -> ('openssl-libs', 'x86_64'); names without a known arch suffix come back unchanged with arch ''."""
    if "." in na:
        n, a = na.rsplit(".", 1)
        if a in ARCHES: return n, a
    return na, ""

def parse_rpm_installed(out):
    """rpm -qa --qf '%{NAME}\t%{ARCH}\t%{EPOCH}\t%{VERSION}-%{RELEASE}\n' -> {(name, arch): evr, name: evr}.
    The EVR is written the way dnf check-update prints it ('1:3.0.7-27.el9' with an epoch, '6.17.9-300.fc45' without), so the
    current and available columns compare like for like. With several arches of one name (multilib) the bare-name key keeps the
    first one seen; lookups prefer the exact (name, arch) pair."""
    m = {}
    for l in out.splitlines():
        f = l.split("\t")
        if len(f) < 4 or not f[0]: continue
        ep = f[2].strip()
        evr = ("%s:%s" % (ep, f[3]) if ep and ep not in ("(none)", "0") else f[3]).strip()
        m[(f[0], f[1])] = evr
        m.setdefault(f[0], evr)
    return m

def rpm_installed_map():
    if not _has("rpm"): return {}
    rc, out, _ = _run(["rpm", "-qa", "--qf", "%{NAME}\t%{ARCH}\t%{EPOCH}\t%{VERSION}-%{RELEASE}\n"], 120)
    return parse_rpm_installed(out) if rc == 0 else {}

def parse_dnf_check(out, sec_names=(), installed=None):
    """dnf check-update rows ('openssl.x86_64  1:3.0.7-28.el9  baseos'). 'current' is the installed EVR from the rpm map
    (exact name + arch first, then the bare name); a package that is not installed yet (new dependency / obsoleting) stays ''."""
    installed = installed or {}
    res = []
    for l in out.splitlines():
        f = l.split()
        if len(f) != 3 or "." not in f[0] or f[0].startswith(("Last", "Obsoleting")) or not re.match(r"^[\w:.+~^-]+$", f[1]): continue
        n, arch = _split_arch(f[0])
        if not arch: n = f[0].rsplit(".", 1)[0]
        cur = installed.get((n, arch)) or installed.get(n) or ""
        res.append({"name": n, "current": cur, "available": f[1], "security": n in sec_names, "source": f[2]})
    return res

def dnf_security_names():
    rc, out, _ = _run(["dnf", "-q", "advisory", "list", "--updates", "--security"], 300)
    if rc != 0 or not out.strip(): rc, out, _ = _run(["dnf", "-q", "updateinfo", "list", "--updates", "security"], 300)
    names = set()
    for l in out.splitlines():
        f = l.split()
        if len(f) >= 3 and re.match(r"[A-Z][A-Za-z0-9]*-\d{4}", f[0]):
            nv = next((x for x in reversed(f[1:]) if re.search(r"-\d[^-]*-[^-]+$", x)), None)
            if nv: names.add(_nevra_name(nv))
    return names

def pending_updates():
    """-> (list, raw simulate output). Read-only: apt-get -s / dnf check-update never change the host."""
    if _has("apt-get"):
        rc, out, err = _run(["apt-get", "-s", "-o", "Debug::NoLocking=1", "upgrade"], 300)
        return parse_apt_sim(out), (out + err)
    if _has("dnf"):
        rc, out, err = _run(["dnf", "-q", "check-update"], 300)
        sec = dnf_security_names()
        return parse_dnf_check(out, sec, rpm_installed_map()), (out + err) or "No updates available (dnf check-update returned nothing)."
    return [], "no supported package manager (apt-get / dnf)"

def reboot_required():
    if os.path.exists("/var/run/reboot-required"): return True
    if _has("needs-restarting"): return _run(["needs-restarting", "-r"], 120)[0] == 1
    if _has("dnf"): return _run(["dnf", "-q", "needs-restarting", "-r"], 120)[0] == 1
    return False

def inventory():
    pend, _raw = pending_updates()
    return {"os": os_details(), "packages": packages()[:20000], "pending": pend[:5000], "reboot_required": reboot_required(),
            "patch_apply_enabled": os.path.exists(PATCH_UNIT), "collected": time.strftime("%Y-%m-%d %H:%M:%S")}

def run_job(job, key_dir):
    """-> result dict for /api/agent/job-result, or None when the job continues in the root patch helper."""
    kind = job.get("type")
    if kind == "refresh_inventory":
        inv = inventory(); return {"status": "Done", "inventory": inv, "output": "Inventory refreshed: %d packages, %d pending updates (%d security), reboot required: %s" % (
            len(inv["packages"]), len(inv["pending"]), sum(1 for p in inv["pending"] if p["security"]), inv["reboot_required"])}
    if kind == "patch_dry_run":
        pend, raw = pending_updates()
        lines = ["DRY RUN (simulation only, nothing installed): %d package(s) would be upgraded, %d security." % (len(pend), sum(1 for p in pend if p["security"]))]
        lines += ["  %s %s -> %s%s" % (p["name"], p["current"] or "", p["available"], "  [security]" if p["security"] else "") for p in pend]
        lines += ["", "--- package manager simulate output ---", raw[-60000:]]
        return {"status": "Done", "exit_code": 0, "output": "\n".join(lines), "pending": pend}
    if kind == "patch_apply":
        if not os.path.exists(PATCH_UNIT):
            return {"status": "Refused", "output": "Patching is not enabled on this host. Re-run the agent installer with MMIT_ENABLE_PATCHING=1 to install the root patch helper (mmit-agent-patch.path)."}
        d = os.path.join(key_dir, PATCH_DIR_NAME); os.makedirs(d, mode=0o700, exist_ok=True)
        req = {"job_id": int(job.get("id") or 0), "reboot_policy": str(job.get("reboot_policy") or "never")}
        tmp = os.path.join(d, "request.tmp")
        with open(tmp, "w") as f: json.dump(req, f)
        os.replace(tmp, os.path.join(d, "request.json"))
        return None
    return {"status": "Failed", "output": "unknown job type %r" % kind}

def patch_results(key_dir):
    """Results the root helper left behind: [(job_id, result dict)], files removed after reading."""
    out = []
    for p in glob.glob(os.path.join(key_dir, PATCH_DIR_NAME, "result-*.json")):
        try:
            with open(p) as f: r = json.load(f)
            os.remove(p); out.append((int(r.get("job_id") or 0), r))
        except (OSError, ValueError): pass
    return out

def patch_helper(key_dir):
    """Runs as root from mmit-agent-patch.service only. Fixed commands (nothing from the request reaches a command line);
    stdout/stderr captured and handed back to the agent as result-<job>.json."""
    d = os.path.join(key_dir, PATCH_DIR_NAME); rq = os.path.join(d, "request.json")
    try:
        fd = os.open(rq, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)); raw = os.read(fd, 4096); os.close(fd); os.remove(rq)
        req = json.loads(raw.decode() or "{}"); jid = int(req.get("job_id") or 0); pol = str(req.get("reboot_policy") or "never")
    except (OSError, ValueError): return
    env = dict(os.environ, DEBIAN_FRONTEND="noninteractive", LC_ALL="C")
    if shutil.which("apt-get"): cmds = [["apt-get", "update"], ["apt-get", "-y", "-o", "Dpkg::Options::=--force-confold", "upgrade"]]
    elif shutil.which("dnf"): cmds = [["dnf", "-y", "upgrade"]]
    else: cmds = []
    log, rc = [], 0 if cmds else 1
    for c in cmds:
        p = subprocess.run(c, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env, universal_newlines=True, timeout=7200)
        log.append("$ " + " ".join(c) + "\n" + p.stdout[-200000:]); rc = p.returncode
        if rc != 0: break
    rb = reboot_required()
    if rc == 0 and rb and pol == "reboot_if_required":
        subprocess.run(["shutdown", "-r", "+5", "MMIT patch run: reboot required"]); log.append("Reboot scheduled in 5 minutes (policy: reboot if required).")
    elif rb: log.append("Reboot required; not rebooting (policy: %s)." % pol)
    res = {"job_id": jid, "status": "Done" if rc == 0 else "Failed", "exit_code": rc, "output": "\n".join(log) or "no supported package manager", "reboot_required": rb}
    tgt = os.path.join(d, "result-%d.json" % jid)
    try: os.remove(tgt)
    except OSError: pass
    fd = os.open(tgt, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    os.write(fd, json.dumps(res).encode()); os.close(fd)
    try: st = os.stat(d); os.chown(tgt, st.st_uid, st.st_gid)
    except OSError: pass

# ---------------------------------------------------------------- 2.4.0: click-only self-update
# Only ever runs because an admin clicked "Update agent" in MMIT (agent_update job). Downloads the script from MMIT with this agent's key,
# refuses on any SHA-256, version or syntax mismatch (the running script is never touched in that case), keeps <script>.bak-<old version>,
# swaps the new file in with os.replace (atomic on the same filesystem) and then exits so systemd / launchd starts the new version.
UPDATE_PATH_PREFIX = "/api/agent/script/"
MAX_SCRIPT = 2 * 1024 * 1024

def fetch_script(server, path, key, ctx):
    req = urllib.request.Request(server.rstrip("/") + path, headers={"X-Agent-Token": key, "User-Agent": "mmit-agent/" + VERSION})
    r = urllib.request.urlopen(req, timeout=60, context=ctx)
    data = r.read(MAX_SCRIPT + 1)
    if len(data) > MAX_SCRIPT: raise ValueError("agent script larger than %d bytes" % MAX_SCRIPT)
    return data, (r.headers.get("X-MMIT-SHA256") or "").lower()

def self_update(job, script_path, fetch):
    """fetch(path) -> (bytes, header sha256). Returns a job-result dict; result['restart'] is True only after a successful replace."""
    want = str(job.get("sha256") or "").lower(); tv = str(job.get("target_version") or ""); path = str(job.get("path") or UPDATE_PATH_PREFIX + "py")
    if not re.match(r"^[0-9a-f]{64}$", want): return {"status": "Refused", "output": "agent_update job has no valid sha256; nothing changed"}
    if not path.startswith(UPDATE_PATH_PREFIX) or ".." in path: return {"status": "Refused", "output": "agent_update path must be under %s; nothing changed" % UPDATE_PATH_PREFIX}
    try: data, hdr = fetch(path)
    except Exception as e: return {"status": "Failed", "output": "download failed (%s: %s); agent %s unchanged" % (type(e).__name__, e, VERSION)}
    got = hashlib.sha256(data).hexdigest()
    if got != want or (hdr and hdr != want):
        return {"status": "Failed", "exit_code": 2, "output": "SHA-256 mismatch: expected %s, got %s%s; update refused, agent %s unchanged" % (want, got, (" (server header %s)" % hdr) if hdr and hdr != want else "", VERSION)}
    m = re.search(rb'^VERSION = "([^"]+)"', data, re.M); newv = m.group(1).decode() if m else ""
    if tv and newv != tv: return {"status": "Failed", "exit_code": 3, "output": "downloaded script is version %r, job expected %r; update refused, agent %s unchanged" % (newv, tv, VERSION)}
    try: compile(data, script_path, "exec")
    except SyntaxError as e: return {"status": "Failed", "exit_code": 4, "output": "downloaded script failed the Python syntax check (%s); update refused, agent %s unchanged" % (e, VERSION)}
    d = os.path.dirname(os.path.abspath(script_path)); base = os.path.basename(script_path)
    tmp = os.path.join(d, "." + base + ".new"); bak = os.path.join(d, base + ".bak-" + re.sub(r"[^0-9A-Za-z.\-]", "_", VERSION))
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o755)
        try: os.write(fd, data); os.fsync(fd)
        finally: os.close(fd)
        os.chmod(tmp, 0o755)
        shutil.copy2(script_path, bak)
        os.replace(tmp, script_path)
    except OSError as e:
        try: os.remove(tmp)
        except OSError: pass
        return {"status": "Failed", "exit_code": 5, "output": "could not replace %s (%s); agent %s unchanged. Re-run the installer once so the agent user owns its folder." % (script_path, e, VERSION)}
    return {"status": "Done", "exit_code": 0, "restart": True, "output": "Agent updated %s -> %s (SHA-256 %s verified, syntax OK). Backup: %s. Restarting into the new version." % (VERSION, newv or tv, got, bak)}

class AgentHTTPError(Exception):
    def __init__(self, code, detail, server_hdr): super().__init__(f"HTTP {code}"); self.code, self.detail, self.server_hdr = code, detail, server_hdr

def post(server, path, body, ctx, key=None):
    h = {"Content-Type": "application/json"}
    if key: h["X-Agent-Token"] = key
    try: r = urllib.request.urlopen(urllib.request.Request(server.rstrip("/") + path, data=json.dumps(body).encode(), headers=h, method="POST"), timeout=15, context=ctx)
    except urllib.error.HTTPError as e:
        raw = (e.read() or b"")[:400].decode("utf-8", "replace")
        try: detail = json.loads(raw).get("detail") or raw
        except ValueError: detail = raw
        raise AgentHTTPError(e.code, str(detail).strip()[:200], e.headers.get("Server", "") if e.headers else "")
    return json.loads(r.read().decode() or "{}")

def explain(server, e):
    """Actionable one-line reason for an enrollment failure (never echoes the token)."""
    if isinstance(e, AgentHTTPError):
        if e.code == 401: return f"MMIT rejected the enrollment: {e.detail}. Create a new token in MMIT > Monitoring > Agents > Add agent (tokens are single-use and expire)."
        if e.code == 403 and ("cloudflare" in e.server_hdr.lower() or "error code: 10" in e.detail):
            return (f"Blocked by a proxy/CDN in front of {server} ({e.server_hdr or 'proxy'}: {e.detail}) before reaching MMIT. "
                    "Use the server's internal URL as MMIT_SERVER, or have the proxy administrator explicitly allow agent access to /api/agent/*.")
        return f"Server returned HTTP {e.code} ({e.server_hdr or 'unknown server'}): {e.detail}"
    if isinstance(e, urllib.error.URLError): return f"Cannot reach {server}: {e.reason}. Check MMIT_SERVER, DNS and TLS (MMIT_INSECURE=1 only for self-signed lab certificates)."
    return f"{type(e).__name__}: {e}"

def ident():
    ip = None
    try: s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect(("10.255.255.255", 1)); ip = s.getsockname()[0]; s.close()
    except Exception: pass
    plat = "macos" if platform.system() == "Darwin" else "windows" if platform.system() == "Windows" else "rhel" if os.path.exists("/etc/redhat-release") else "ubuntu"
    serial = None
    for f in ("/sys/class/dmi/id/product_serial",):
        try: serial = open(f).read().strip() or None
        except Exception: pass
    return {"hostname": socket.gethostname(), "ip": ip, "os": _os_name(), "platform": plat, "version": VERSION, "serial": serial, "caps": CAPS}

def save_key(path, key):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600); os.write(fd, key.encode()); os.close(fd)

def main():
    p = argparse.ArgumentParser(); p.add_argument("--server", required=True); p.add_argument("--token"); p.add_argument("--enroll"); p.add_argument("--key-file", default="/etc/mmit-agent/agent.key")
    p.add_argument("--interval", type=int, default=60); p.add_argument("--once", action="store_true"); p.add_argument("--insecure", action="store_true")
    p.add_argument("--patch-helper", action="store_true", help="root patch helper (mmit-agent-patch.service only)")
    a = p.parse_args()
    if a.patch_helper: return patch_helper(os.path.dirname(a.key_file) or ".")
    ctx = ssl._create_unverified_context() if a.insecure else None
    key = a.token
    if not key and os.path.exists(a.key_file): key = open(a.key_file).read().strip()
    if not key:
        if not a.enroll: raise SystemExit("No agent key yet: run once with --enroll <token> from the Matt's Master IT Tool 'Add Agent' wizard")
        try: r = post(a.server, "/api/agent/enroll", dict(ident(), token=a.enroll), ctx)
        except Exception as e: raise SystemExit("MMIT agent enrollment failed: " + explain(a.server, e))
        key = r["agent_key"]; save_key(a.key_file, key)
        print("Enrolled as asset", r["asset_id"])
    key_dir = os.path.dirname(a.key_file) or "."
    n, want_inv = 0, True
    while True:
        path_file = os.path.join(key_dir, "cert-paths.txt")
        body = dict(ident(), cpu=cpu_percent(), mem=mem_percent(), disk=disk_percent(), uptime=uptime(), certs=read_certs(path_file))
        if want_inv or n % INV_EVERY == 0:
            try: body["inventory"] = inventory()
            except Exception as e: print("inventory failed:", type(e).__name__, e)
        want_inv = False; n += 1
        try:
            r = post(a.server, "/api/agent/ingest", body, ctx, key); print(time.strftime("%H:%M:%S"), "->", {k: v for k, v in r.items() if k in ("status", "jobs")})
            if isinstance(r.get("watch_cert_paths"), list):
                try:
                    with open(path_file, "w") as f: f.write("\n".join(str(x) for x in r["watch_cert_paths"] if str(x).startswith("/")))
                except OSError: pass
            if r.get("new_agent_key"): key = r["new_agent_key"]; save_key(a.key_file, key); print("Agent key rotated")
            if r.get("send_inventory"): want_inv = True
            restart = False
            for job in (r.get("jobs") or [])[:5]:
                try:
                    if job.get("type") == "agent_update":
                        res = self_update(job, os.path.abspath(__file__), lambda pth: fetch_script(a.server, pth, key, ctx))
                    else: res = run_job(job, key_dir)
                except Exception as e: res = {"status": "Failed", "output": "%s: %s" % (type(e).__name__, e)}
                if res is None: res = {"status": "Running", "output": "Handed to the root patch helper; output follows when it finishes."}
                restart = restart or bool(res.pop("restart", False))
                post(a.server, "/api/agent/job-result", dict(res, job_id=job.get("id")), ctx, key)
            for jid, res in patch_results(key_dir):
                post(a.server, "/api/agent/job-result", dict(res, job_id=jid), ctx, key)
            if restart:
                print("Agent script replaced; exiting so the service manager starts the new version"); sys.stdout.flush(); sys.exit(0)
        except Exception as e: print("send failed:", e)
        if a.once: break
        time.sleep(a.interval)

if __name__ == "__main__": main()
