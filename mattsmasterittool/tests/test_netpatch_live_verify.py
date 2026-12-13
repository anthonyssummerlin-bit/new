"""End-to-end tests for scripts/netpatch_live_verify.py (RS-151) against LOCAL fake devices only.

Real HTTP servers on 127.0.0.1 (ephemeral ports) stand in for a FortiOS REST API and a PAN-OS XML API (solo firewall, and a
Panorama with one managed firewall). The CLI runs as a subprocess with a clean environment (no PYTHONPATH, no CSRF auto-patch hook,
its own TMPDIR) and drives MMIT's real app.p4.fortigate_upgrade / app.p4.panos_upgrade code. No lab device, no internet.
Covers: FortiGate pre-flight (licensed; unlicensed with empty FortiGuard list or 403 -> upload guidance, no crash), roundtrip refused
without --confirm-live-lab and restoring the exact starting version with it (FortiGuard and upload sources), PAN-OS solo pre-flight and
roundtrip, Panorama-managed roundtrip (the firewall's own API is never contacted), argument refusals, and secret redaction in stdout,
stderr and the --json-out report."""
import base64, glob, json, os, re, shutil, stat, subprocess, sys, tempfile, threading
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlsplit, parse_qs

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "scripts", "netpatch_live_verify.py")
D = tempfile.mkdtemp(prefix="nplv-"); TMP = os.path.join(D, "tmp"); os.makedirs(TMP)
TOKEN = "fgt-verify-token-" + "Q2hhbmdlTWVQbGVhc2U" * 2
PANKEY = "LUFRPT1-VERIFY-KEY-" + "Zm9vYmFyYmF6cXV4" * 2
CFG_SECRET = "ENC-SECRET-CONFIG-VALUE-0123456789"
def ok(m): print("PASS", m)


# ---------------------------------------------------------------- fake FortiOS REST API
class FGT:
    def __init__(s, name, ver, avail, ha="standalone", serial="FGT61ETK00000000"):
        s.name, s.ver, s.avail, s.ha, s.serial = name, ver, list(avail), ha, serial
        s.down, s.calls, s.upgrades, s.violations, s.fw_forbidden = 0, [], [], [], False
    def image(s, ident):
        for v in s.avail:
            if ident in ("IMG" + v.replace(".", ""), "v" + v): return v

def fgt_handler(dev):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def _send(self, code, obj=None, raw=None):
            body = raw if raw is not None else json.dumps(obj).encode()
            self.send_response(code); self.send_header("Content-Type", "application/json" if raw is None else "application/octet-stream")
            self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
        def _route(self, method):
            u = urlsplit(self.path); qs = parse_qs(u.query)
            dev.calls.append((method, u.path))
            if "access_token" in qs: dev.violations.append(self.path); return self._send(400, {"status": "error"})
            if self.headers.get("Authorization") != f"Bearer {TOKEN}": return self._send(401, {"status": "error"})
            n = int(self.headers.get("Content-Length") or 0); body = json.loads(self.rfile.read(n) or b"{}") if n else {}
            ok_ = lambda r, **kw: self._send(200, {"http_status": 200, "status": "success", "results": r, **kw})
            if u.path == "/api/v2/monitor/system/status":
                if dev.down: dev.down -= 1; return self._send(503, {"status": "error"})
                return ok_({"model_name": "FortiGate", "model_number": "61E", "model": "FGT61E", "hostname": dev.name}, serial=dev.serial, version="v" + dev.ver, build=1639)
            if dev.down: return self._send(503, {"status": "error"})
            if u.path == "/api/v2/monitor/system/firmware":
                if dev.fw_forbidden: return self._send(403, {"status": "error", "http_status": 403})
                return ok_({"current": {"version": "v" + dev.ver}, "available": [{"id": "IMG" + v.replace(".", ""), "version": "v" + v} for v in dev.avail]})
            if u.path == "/api/v2/cmdb/system/ha": return ok_({"mode": dev.ha, "uninterruptible-upgrade": "enable"})
            if u.path == "/api/v2/monitor/system/ha-peer": return ok_([])
            if u.path == "/api/v2/monitor/system/resource/usage": return ok_({"cpu": [{"current": 7}], "mem": [{"current": 41}]})
            if u.path == "/api/v2/monitor/system/config/backup":
                return self._send(200, raw=(f"#config-version=FGT61E-{dev.ver}\nconfig system admin\n edit admin\n set password {CFG_SECRET}\n next\nend\n").encode())
            if u.path == "/api/v2/monitor/system/firmware/upgrade" and method == "POST":
                dev.upgrades.append({k: (v if k != "file_content" else "<%d b64 chars>" % len(v)) for k, v in body.items()})
                if body.get("source") == "fortiguard": v = dev.image(body.get("filename") or "")
                elif body.get("source") == "upload": v = (re.search(rb"FAKEFW (\S+)", base64.b64decode(body.get("file_content") or "")) or [None, b""])[1].decode() or None
                else: v = None
                if not v: return self._send(200, {"http_status": 200, "status": "error", "error": -1})
                dev.ver, dev.down = v, 2
                return ok_({"status": "success"})
            return self._send(404, {"status": "error"})
        def do_GET(self): self._route("GET")
        def do_POST(self): self._route("POST")
    return H


# ---------------------------------------------------------------- fake PAN-OS XML API (solo firewall; Panorama + managed firewall)
JOBS = {}
def xml(inner): return f'<response status="success"><result>{inner}</result></response>'
ERR = '<response status="error"><msg><line>failed</line></msg></response>'
class PAN:
    def __init__(s, kind, ver, serial, hostname, avail, family="vm"):
        s.kind, s.ver, s.serial, s.hostname, s.avail, s.family = kind, ver, serial, hostname, list(avail), family
        s.dl, s.pending, s.down, s.managed, s.calls, s.violations = {ver}, None, 0, [], [], []
def pjob(effect=None):
    jid = str(len(JOBS) + 1); JOBS[jid] = {"polls": 0, "effect": effect}; return xml(f"<job>{jid}</job>")
def phandle(d, cmd):
    if cmd == "<show><system><info></info></system></show>":
        if d.down: d.down -= 1; raise ConnectionError("down")
        return xml(f"<system><hostname>{d.hostname}</hostname><serial>{d.serial}</serial><sw-version>{d.ver}</sw-version><model>{'Panorama' if d.kind == 'panorama' else 'PA-VM'}</model>"
                   f"<family>{d.family}</family><app-version>8999-9999</app-version><threat-version>8999-9999</threat-version></system>")
    if cmd == "<show><high-availability><state></state></high-availability></show>": return xml("<enabled>no</enabled>")
    if cmd == "<show><system><disk-space></disk-space></system></show>": return xml("<![CDATA[Filesystem Size Used Avail Use% Mounted on\n/dev/sda5 16G 5G 11G 31% /opt/panrepo]]>")
    if cmd == "<request><system><software><check></check></software></system></request>": return xml("<sw-updates><versions/></sw-updates>")
    if cmd == "<request><system><software><info></info></software></system></request>":
        return xml("<sw-updates><versions>" + "".join(f"<entry><version>{v}</version><downloaded>{'yes' if v in d.dl else 'no'}</downloaded><current>{'yes' if v == d.ver else 'no'}</current></entry>" for v in d.avail) + "</versions></sw-updates>")
    if cmd == "<show><devices><all></all></devices></show>":
        return xml("<devices>" + "".join(f"<entry name='{m.serial}'><serial>{m.serial}</serial><hostname>{m.hostname}</hostname><ip-address>198.51.100.10</ip-address><sw-version>{m.ver}</sw-version>"
                                         f"<family>{m.family}</family><connected>yes</connected></entry>" for m in d.managed) + "</devices>")
    m = re.match(r"<show><jobs><id>(\d+)</id></jobs></show>", cmd)
    if m:
        j = JOBS[m[1]]; j["polls"] += 1
        if j["polls"] < 2: return xml("<job><status>ACT</status><result>PEND</result><progress>40</progress></job>")
        if j["effect"]: j["effect"](); j["effect"] = None
        return xml("<job><status>FIN</status><result>OK</result><progress>100</progress><details><line>done</line></details></job>")
    m = re.match(r"<request><system><software><download><version>([^<]+)</version>", cmd)
    if m: return pjob(lambda v=m[1]: d.dl.add(v)) if m[1] in d.avail else ERR
    m = re.match(r"<request><system><software><install><version>([^<]+)</version>", cmd)
    if m: return pjob(lambda v=m[1]: setattr(d, "pending", v)) if m[1] in d.dl else ERR
    if cmd == "<request><restart><system></system></restart></request>":
        if d.pending: d.ver, d.pending = d.pending, None
        d.down = 2; return xml("<msg>restarting</msg>")
    if d.kind == "panorama":
        if cmd == "<request><batch><software><info></info></software></batch></request>":
            vs = sorted({v for x in d.managed for v in x.avail})
            return xml("<sw-updates><versions>" + "".join(f"<entry><version>{v}</version><filename>PanOS_vm-{v}</filename><downloaded>no</downloaded></entry>" for v in vs) + "</versions></sw-updates>")
        m = re.match(r"<request><batch><software><download><file>PanOS_vm-([^<]+)</file>", cmd)
        if m: return pjob(lambda v=m[1]: [x.dl.add(v) for x in d.managed])
        m = re.match(r"<request><batch><software><upload-install><devices>([^<]+)</devices><file>PanOS_vm-([^<]+)</file>", cmd)
        if m:
            fw = next(x for x in d.managed if x.serial == m[1]); return pjob(lambda v=m[2]: setattr(fw, "pending", v)) if m[2] in fw.dl else ERR
        m = re.match(r"<request><batch><reboot><devices>([^<]+)</devices>", cmd)
        if m: return phandle(next(x for x in d.managed if x.serial == m[1]), "<request><restart><system></system></restart></request>")
    return ERR
def pan_handler(dev):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_POST(self):
            n = int(self.headers.get("Content-Length") or 0); form = parse_qs(self.rfile.read(n).decode()); one = lambda k: (form.get(k) or [""])[0]
            dev.calls.append(one("cmd"))
            if "key" in form or self.headers.get("X-PAN-KEY") != PANKEY:
                if "key" in form: dev.violations.append("key in body")
                self.send_response(403); self.send_header("Content-Length", "0"); self.end_headers(); return
            try:
                tgt = one("target"); d = next(x for x in dev.managed if x.serial == tgt) if tgt else dev
                body = phandle(d, one("cmd")).encode(); code = 200
            except ConnectionError: body, code = b"down", 503
            self.send_response(code); self.send_header("Content-Type", "text/xml"); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    return H

SERVERS = []
def serve(dev, mk):
    s = ThreadingHTTPServer(("127.0.0.1", 0), mk(dev)); threading.Thread(target=s.serve_forever, daemon=True).start(); SERVERS.append(s); return "127.0.0.1:%d" % s.server_address[1]


# ---------------------------------------------------------------- CLI runner (clean env; no PYTHONPATH)
def cli(*args, token=TOKEN, key_env="MMIT_VERIFY_TOKEN", set_env=True):
    env = {"PATH": os.environ.get("PATH", ""), "HOME": D, "TMPDIR": TMP}
    if set_env: env[key_env] = token
    assert "PYTHONPATH" not in env
    p = subprocess.run([sys.executable, SCRIPT, *args, "--scheme", "http", "--poll-seconds", "0", "--max-polls", "8"], cwd=D, env=env, capture_output=True, text=True, timeout=600)
    return p.returncode, p.stdout, p.stderr
def clean(out, err):
    assert "Traceback" not in out + err, (out + err)[-2000:]
    for secret in (TOKEN, PANKEY, CFG_SECRET): assert secret not in out + err and secret[:20] not in out + err
def no_leftovers(): assert not os.listdir(TMP), os.listdir(TMP)      # the throw-away MMIT database is always removed

AV = ["7.2.8", "7.2.9", "7.4.5"]

# ---------------------------------------------------------------- 1. FortiGate pre-flight, licensed
d1 = FGT("fgt-lic", "7.2.8", AV); h1 = serve(d1, fgt_handler)
rc, out, err = cli("--vendor", "fortigate", "--host", h1, "--target", "7.4.5"); clean(out, err)
assert rc == 0 and "RESULT: PASS" in out and "read-only" in out and "[FAIL" not in out and "[WARN" not in out, out
assert "FortiOS 7.2.8" in out and "SHA-256" in out and CFG_SECRET not in out
assert d1.ver == "7.2.8" and not d1.upgrades and not [c for c in d1.calls if c[0] == "POST"] and not d1.violations     # strictly read-only
assert all(c[1].startswith("/api/v2/monitor/system") or c[1] == "/api/v2/cmdb/system/ha" for c in d1.calls)
rc, out, err = cli("--vendor", "fortigate", "--host", h1); clean(out, err)                                          # no --target: path check skipped, still read-only
assert rc == 0 and "[SKIP] Upgrade path" in out and "RESULT: PASS" in out and not d1.upgrades, out
rc, out, err = cli("--vendor", "fortigate", "--host", h1, "--target", "7.4.5", "--mode", "preflight", "--vdom", "root"); assert rc == 0
no_leftovers()
ok("fortigate pre-flight (licensed fake): PASS, read-only (no POST, no image load), Bearer header only, hashed backup, no-target path SKIP")

# ---------------------------------------------------------------- 2. FortiGate pre-flight, unlicensed
d2 = FGT("fgt-unlic", "7.2.8", []); h2 = serve(d2, fgt_handler)
rc, out, err = cli("--vendor", "fortigate", "--host", h2); clean(out, err)
assert rc == 0 and "RESULT: WARN" in out and "[WARN] Firmware inventory (FortiGuard)" in out and "upload" in out.lower(), out          # warning, no failure without a target
rc, out, err = cli("--vendor", "fortigate", "--host", h2, "--target", "7.2.10"); clean(out, err)
assert rc == 1 and "[FAIL] Upgrade path" in out and "GUIDANCE" in out and "--source upload" in out and "RESULT: FAIL" in out, out    # clean failure + guidance, no crash
d2.fw_forbidden = True
rc, out, err = cli("--vendor", "fortigate", "--host", h2, "--target", "7.2.10"); clean(out, err)
assert rc == 1 and "HTTP 403" in out and "GUIDANCE" in out and "--source upload" in out, out
fw = os.path.join(D, "FGT_61E-v7.out"); open(fw, "wb").write(b"FAKEFW 7.2.10 " + b"x" * 64)
rc, out, err = cli("--vendor", "fortigate", "--host", h2, "--target", "7.2.10", "--source", "upload", "--firmware-file", fw, "--json-out", os.path.join(D, "r2.json")); clean(out, err)
assert rc == 0 and "RESULT: PASS" in out and "Upload image: FGT_61E-v7.out" in out and "SHA-256" in out, out
assert not d2.upgrades and not [c for c in d2.calls if c[0] == "POST"] and d2.ver == "7.2.8"
no_leftovers()
ok("fortigate pre-flight (unlicensed fake): empty FortiGuard list / 403 -> WARN or clean FAIL with upload guidance and no crash; upload source PASS; nothing changed")

# ---------------------------------------------------------------- 3. FortiGate roundtrip
d3 = FGT("fgt-rt", "7.2.8", AV); h3 = serve(d3, fgt_handler)
rc, out, err = cli("--vendor", "fortigate", "--host", h3, "--mode", "roundtrip", "--target", "7.4.5"); clean(out, err)
assert rc == 2 and "REFUSED" in out + err and "--confirm-live-lab" in out + err and d3.calls == [] and d3.ver == "7.2.8", (rc, out, err)   # refused before any request
rc, out, err = cli("--vendor", "fortigate", "--host", h3, "--mode", "roundtrip", "--confirm-live-lab"); assert rc == 2 and d3.calls == [] and "--target" in err
rc, out, err = cli("--vendor", "fortigate", "--host", h3, "--mode", "roundtrip", "--confirm-live-lab", "--target", "7.2.8"); assert rc == 2 and not d3.upgrades
J3 = os.path.join(D, "r3.json")
rc, out, err = cli("--vendor", "fortigate", "--host", h3, "--mode", "roundtrip", "--confirm-live-lab", "--target", "7.4.5", "--json-out", J3); clean(out, err)
assert rc == 0 and "RESULT: PASS" in out and "Verified on the device: reports 7.4.5" in out and "Restoration check: device reports 7.2.8" in out, out
assert d3.serial not in out and d3.serial not in open(J3).read() and d3.serial[-4:] in out        # serial numbers are masked (last four kept)
assert d3.ver == "7.2.8" and [(u["source"], u["filename"]) for u in d3.upgrades] == [("fortiguard", "IMG745"), ("fortiguard", "IMG728")], d3.upgrades
assert "Step 1: move to target" in out and "Step 2: restore the starting version" in out and out.count("[PASS] Verified on the device") == 2
rep = json.load(open(J3)); assert rep["result"] == "PASS" and rep["start_version"] == "7.2.8" and rep["final_version"] == "7.2.8" and rep["exit_code"] == 0
assert [p["name"] for p in rep["phases"]] == ["preflight", "Step 1: move to target", "Step 2: restore the starting version"] and not d3.violations
assert stat.S_IMODE(os.stat(J3).st_mode) == 0o600
no_leftovers()
# upload source: unlicensed FortiGate, one image per direction
d4 = FGT("fgt-rt-up", "7.2.8", []); h4 = serve(d4, fgt_handler)
fw_fwd = os.path.join(D, "fwd.out"); fw_back = os.path.join(D, "back.out"); open(fw_fwd, "wb").write(b"FAKEFW 7.4.5 " + b"y" * 32); open(fw_back, "wb").write(b"FAKEFW 7.2.8 " + b"z" * 32)
rc, out, err = cli("--vendor", "fortigate", "--host", h4, "--mode", "roundtrip", "--confirm-live-lab", "--target", "7.4.5", "--source", "upload", "--firmware-file", fw_fwd); assert rc == 2 and d4.calls == [] and "--rollback-firmware-file" in err
rc, out, err = cli("--vendor", "fortigate", "--host", h4, "--mode", "roundtrip", "--confirm-live-lab", "--target", "7.4.5", "--source", "upload", "--firmware-file", fw_fwd,
                   "--rollback-firmware-file", fw_back); clean(out, err)
assert rc == 0 and "RESULT: PASS" in out and d4.ver == "7.2.8" and [u["source"] for u in d4.upgrades] == ["upload", "upload"], (out, d4.upgrades)
no_leftovers()
ok("fortigate roundtrip: refused without --confirm-live-lab (zero requests); with it: pre-flight, upgrade, verify, automatic restore to the exact starting version (FortiGuard and upload sources)")

# ---------------------------------------------------------------- 4. PAN-OS solo
p1 = PAN("firewall", "11.1.4", "000000000010", "fw-solo", ["11.1.4", "11.1.6"]); s1 = serve(p1, pan_handler)
rc, out, err = cli("--vendor", "panos-solo", "--host", s1, "--target", "11.1.6", token=PANKEY); clean(out, err)
assert rc == 0 and "RESULT: PASS" in out and "fw-solo" in out and "[PASS] Upgrade path" in out and "[FAIL" not in out, out
assert p1.ver == "11.1.4" and not [c for c in p1.calls if re.search(r"download|install|restart|reboot", c)] and not p1.violations         # read-only
rc, out, err = cli("--vendor", "panos-solo", "--host", s1, "--mode", "roundtrip", "--target", "11.1.6", token=PANKEY); assert rc == 2 and "REFUSED" in err
n0 = len(p1.calls)
J5 = os.path.join(D, "r5.json")
rc, out, err = cli("--vendor", "panos-solo", "--host", s1, "--mode", "roundtrip", "--confirm-live-lab", "--target", "11.1.6", "--json-out", J5, token=PANKEY); clean(out, err)
assert rc == 0 and "RESULT: PASS" in out and "Verified on the device: reports 11.1.6" in out and "Restoration check: device reports 11.1.4" in out, out
assert p1.ver == "11.1.4" and not p1.violations
inst = [c for c in p1.calls[n0:] if "<install><version>" in c]; assert [re.search(r"<version>([^<]+)", c)[1] for c in inst] == ["11.1.6", "11.1.4"], inst
assert sum(1 for c in p1.calls[n0:] if "<restart>" in c) == 2
assert json.load(open(J5))["result"] == "PASS"
no_leftovers()
ok("panos-solo: read-only pre-flight PASS (no download / install / reboot); roundtrip refused without --confirm-live-lab; upgrade 11.1.4 -> 11.1.6 and automatic downgrade back to 11.1.4, X-PAN-KEY header only")

# ---------------------------------------------------------------- 5. PAN-OS Panorama-managed (firewall's own API never contacted)
fw = PAN("firewall", "11.1.4", "000000000030", "fw-edge", ["11.1.4", "11.1.6"]); sfw = serve(fw, pan_handler)
pano = PAN("panorama", "11.2.0", "000000000020", "pano1", ["11.2.0"]); pano.managed = [fw]; sp = serve(pano, pan_handler)
rc, out, err = cli("--vendor", "panos-panorama", "--panorama-host", sp, "--target-serial", "000000000030", "--target", "11.1.6", key_env="MMIT_VERIFY_PANO_KEY", token=PANKEY); clean(out, err)
assert rc == 0 and "RESULT: PASS" in out and "[PASS] Panorama first" in out and "fw-edge" in out, out
rc, out, err = cli("--vendor", "panos-panorama", "--panorama-host", sp, "--target-serial", "000000000030", "--target", "11.1.6", "--mode", "roundtrip", "--confirm-live-lab",
                   key_env="MMIT_VERIFY_PANO_KEY", token=PANKEY); clean(out, err)
assert rc == 0 and "RESULT: PASS" in out and fw.ver == "11.1.4" and not pano.violations, out
assert any("<batch><software><upload-install><devices>000000000030" in c for c in pano.calls) and any("<batch><reboot><devices>000000000030" in c for c in pano.calls)
assert sfw and fw.calls == [], "the managed firewall's own API must never be contacted"
no_leftovers()
ok("panos-panorama: pre-flight and roundtrip go only through Panorama (batch deployment, target=<serial>); the firewall's own API gets zero requests; restored to 11.1.4")

# ---------------------------------------------------------------- 6. refusals and failure handling
rc, out, err = cli("--vendor", "fortigate", "--host", "198.51.100.7", "--scheme", "http"); assert rc == 2 and "loopback" in err                    # clear text only on loopback
rc, out, err = cli("--vendor", "fortigate", "--host", h1, set_env=False); assert rc == 2 and "MMIT_VERIFY_TOKEN" in err and d1.calls[-1][0] in ("GET", "POST")
rc, out, err = cli("--vendor", "panos-panorama", "--panorama-host", sp, "--target-serial", "000000000030", set_env=False); assert rc == 2 and "MMIT_VERIFY_PANO_KEY" in err
rc, out, err = cli("--vendor", "fortigate", "--host", h1, "--api-key-env", "MY_LAB_TOKEN", set_env=False); assert rc == 2 and "MY_LAB_TOKEN" in err
rc, out, err = cli("--vendor", "fortigate", "--host", h1, token="wrong-" + TOKEN); assert rc == 1 and "Traceback" not in out + err and "wrong-" + TOKEN not in out + err and TOKEN not in out + err, (out, err)
rc, out, err = cli("--vendor", "panos-solo", "--host", s1, "--source", "upload", token=PANKEY); assert rc == 2
rc, out, err = cli("--vendor", "panos-panorama", "--panorama-host", sp); assert rc == 2 and "--target-serial" in err
rc, out, err = cli("--vendor", "fortigate", "--host", "127.0.0.1:9"); assert rc == 1 and "Traceback" not in out + err                         # nothing listening: clean failure
no_leftovers()
ok("refusals: http only on loopback, missing / custom env var named without its value, wrong token -> clean FAIL, wrong flag combinations, unreachable device -> clean FAIL, temp DB always removed")

# ---------------------------------------------------------------- 7. secret redaction
LEAK = "LEAKCHECK-" + "k9Zq" * 10
d9 = FGT("fgt-leak", "7.2.8", AV); h9 = serve(d9, fgt_handler)
for args, key_env, token, dev_calls in (
        (("--vendor", "fortigate", "--host", h9, "--mode", "roundtrip", "--confirm-live-lab", "--target", "7.4.5"), "MMIT_VERIFY_TOKEN", TOKEN, d9.calls),
        (("--vendor", "panos-solo", "--host", s1, "--mode", "roundtrip", "--confirm-live-lab", "--target", "11.1.6"), "MMIT_VERIFY_TOKEN", PANKEY, p1.calls)):
    jp = os.path.join(D, "redact-%d.json" % len(dev_calls))
    rc, out, err = cli(*args, "--json-out", jp, token=token); blob = out + err + open(jp).read()
    assert rc in (0, 1), (rc, out, err)
    for secret in (TOKEN, PANKEY, token, token[:20], token[-20:], CFG_SECRET, "Bearer " + token, "X-PAN-KEY: " + token):
        assert secret not in blob, secret[:12]
import importlib.util
spec = importlib.util.spec_from_file_location("nplv", SCRIPT); mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
mod.R.add(LEAK); line = f"boom {LEAK} Authorization: Bearer abc.DEF-123 X-PAN-KEY: {LEAK} https://h/api/?type=op&key=zzz999 access_token=qqq"
red = mod.R(line); assert LEAK not in red and "abc.DEF-123" not in red and "zzz999" not in red and "qqq" not in red and red.count("***") >= 4, red
assert mod.split_host("[::1]:8443") == ("::1", 8443) and mod.split_host("lab.example:444") == ("lab.example", 444) and mod.split_host("198.51.100.5") == ("198.51.100.5", 443)
assert mod.is_loopback("127.0.0.1") and mod.is_loopback("localhost") and not mod.is_loopback("198.51.100.5")
no_leftovers()
ok("secret redaction: API key / token, Bearer and X-PAN-KEY header forms, key= and access_token= query forms never reach stdout, stderr or the --json-out report")

# ---------------------------------------------------------------- 8. documentation stays in step with the code
import ast
src = open(os.path.join(ROOT, "app", "p4", "netpatch.py")).read()
vendors = [n for n in ast.walk(ast.parse(src)) if isinstance(n, ast.Assign) and getattr(n.targets[0], "id", "") == "VENDORS"][0]
labels = sorted((v.elts[0].value for v in vendors.value.values), key=str.lower); assert len(labels) == 15
doc = open(os.path.join(ROOT, "docs", "NETWORK-PATCHING.md")).read()
table = re.search(r"## Supported vendors.*?\n\n(\|.*?)\n\n", doc, re.S)[1]
rows = [r.split("|")[1].strip() for r in table.splitlines()[2:]]
assert rows == labels, (rows, labels)                                    # all 15 vendors, strict alphabetical order (same order as /netpatch)
for opt in re.findall(r"add_argument\(\"(--[a-z-]+)\"", open(SCRIPT).read()): assert "`" + opt in doc, opt
opts = [r.split("|")[1].strip().strip("`").split()[0] for r in re.search(r"### Options\n\n(\|.*?)\n\n", doc, re.S)[1].splitlines()[2:]]
assert opts == sorted(opts) and "--vendor" in opts, opts                 # option table alphabetical
assert not re.search(r"192\.168\.|\b10\.\d+\.\d+\.\d+\b", doc + open(SCRIPT).read()), "documentation / script must use RFC 5737 addresses only"
ok("documentation: all 15 vendors listed in strict alphabetical order, every CLI option documented (alphabetical), only RFC 5737 example addresses")

for s in SERVERS: s.shutdown()
shutil.rmtree(D, ignore_errors=True)
print("ALL PASS")
