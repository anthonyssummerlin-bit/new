"""0.33.0 Off-box config backup export (FTP / FTPS, Git, SFTP): RBAC + CSRF, path hierarchy + traversal sanitizing, secret encryption and
URL / token redaction, live Git export to a local bare repo (dated + latest + idempotent re-sync, no empty commit), live SFTP export to an
in-process paramiko SFTP server (password + key auth, host-key pinning), FTPS explicit / plain FTP export against a recording fake,
Test connection, Sync now, Sync all, run history + audit, schedule OFF by default / never at startup, nav entry alphabetical."""
import os, sys, tempfile, re, socket, threading, subprocess, time, datetime as dt
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
os.environ["ITOPS_EXPORT_ALLOW_FILE"] = "1"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)
import paramiko
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, q
from app import nav
def ok(m): print("PASS", m)

adm = {"username": "x", "is_platform_admin": True, "is_admin": True, "group_list": ["Admin"]}
sec = [s for s in nav.menu_for(adm, "/netcfg/exports")["sections"] if s["name"] == "Operate"][0]
labels = [l for _h, l in sec["links"]]; assert "Config backup export" in labels and all([l for _h, l in b["links"]] == sorted([l for _h, l in b["links"]], key=str.lower) for b in sec["subs"])
net = {"username": "n", "is_platform_admin": False, "is_admin": False, "group_list": ["Network"]}
assert "/netcfg/exports" not in {h for s in nav.menu_for(net, "/")["sections"] for h, _l in s["links"]}
ok("nav: Config backup export under Assets & Network, alphabetical, global admins only")

from app.p4 import cfgexport as X
assert list(X.KINDS.values()) == sorted(X.KINDS.values()); ok("destination types alphabetical: FTP / FTPS, Git, SFTP")
# ---- sanitizing
assert X.seg("../../etc") == "etc" and X.seg("..") == "unknown" and X.seg("/root") == "root" and X.seg("a b/c") == "a_b_c" and X.seg("") == "unknown"
assert X.prefix_parts("/../a//b/./../c") == ["a", "b", "c"] and X.prefix_parts("") == []
dp, lp = X.rel_paths("../evil/", "/../Lab Site", "fortinet", "../../etc/passwd", "2026-12-11 21:05:09", 7, "config system global\n")
assert dp == "evil/Lab_Site/fortinet/etc_passwd/2026/12/11/etc_passwd_20261211-210509_v7.cfg" and lp == "evil/Lab_Site/fortinet/etc_passwd/latest.cfg", (dp, lp)
assert ".." not in dp and not dp.startswith("/")
assert X.rel_paths("", "", "", "fw1", "2026-01-02 03:04:05", 1, "<config/>")[1] == "unassigned-site/unknown-vendor/fw1/latest.xml"
for bad in ("../x", "/a/../b", "a/;rm -rf"):
    try: X.remote_base(bad); raise AssertionError(bad)
    except ValueError: pass
assert X.remote_base("/backups//mmit/") == "/backups/mmit"
ok("path hierarchy <prefix>/<site>/<vendor>/<device>/YYYY/MM/DD + latest; every segment sanitized ('..', leading '/', unsafe chars)")
# ---- URL validation + redaction
for bad in ("https://user:ghp_abcdefgh12345678@github.com/a/b.git", "http://git.example.com/a.git", "-oProxyCommand=x", "https://tok@h/a"):
    try: X.check_repo_url(bad); raise AssertionError(bad)
    except ValueError: pass
assert X.check_repo_url("git@github.com:org/repo.git") and X.check_repo_url("ssh://git@h:2222/r.git") and X.check_repo_url("https://h/r.git")
for bad in ("-x", "a..b", "x.lock", "/m"):
    try: X.check_branch(bad); raise AssertionError(bad)
    except ValueError: pass
TOK = "ghp_SuperSecretToken1234567890abcd"
r = X.redact(f"fatal: unable to access 'https://x:{TOK}@h/r.git/': password=hunter22 -----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY----- glpat-abcdefgh123", [TOK])
assert TOK not in r and "hunter22" not in r and "abc\n" not in r and "glpat-abcdefgh123" not in r and "***" in r, r
ok("repo URL rules (no userinfo/token in URL, no http, no option injection), branch rules, redaction of tokens / URLs / keys")

# ---- fixtures: devices with stored configs
FG = "config system global\n set hostname lab-fgt\nend\nconfig firewall policy\nend\n"
def dev(name, site, vendor, body, ts="2026-12-11 21:00:00"):
    a = ex("INSERT INTO assets(name,type,site,ip) VALUES(?,?,?,?)", (name, "Firewall", site, "198.51.100.9"))
    ex("INSERT INTO cfg_targets(asset_id,vendor,method,interval_hours,who,next_pull) VALUES(?,?,?,?,?,?)", (a, vendor, "manual", 24, "t", "9999"))
    v = ex("INSERT INTO cfg_versions(asset_id,ts,sha,size,body,source,who) VALUES(?,?,?,?,?,?,?)", (a, ts, "x", len(body), body, "upload", "t"))
    return a, v

with TestClient(app, raise_server_exceptions=True) as c:
    A1, V1 = dev("lab-fgt", "Lab A", "fortinet", FG)
    A2, V2 = dev("../../etc/passwd", "/../Lab B", "cisco", "hostname rtr\ninterface Gi1\n end\n")
    A3, _ = dev("banner-only", "Lab A", "fortinet", "(Press 'a' to accept):")
    r = c.get("/netcfg/exports", follow_redirects=False); assert r.status_code in (302, 303) and "/login" in r.headers["location"]; ok("signed out /netcfg/exports -> /login")
    for un, g, pa in (("padm", "Admin", 1), ("net1", "Network", 0)):
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", (un, hashpw("Pw-12345678!x"), un, f"{un}@x.invalid", g, pa))
    def login(cl, un):
        t = cl.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', t)
        cl.post("/login", data={"username": un, "password": "Pw-12345678!x", **({"csrf_token": m.group(1)} if m else {})})
    def tok(cl): return (re.search(r'name="csrf-token" content="([^"]+)"', cl.get("/about").text) or [None, ""])[1]
    with TestClient(app) as c2:
        login(c2, "net1"); t2 = tok(c2)
        assert c2.get("/netcfg/exports").status_code == 403
        for path in ("/netcfg/exports", "/netcfg/exports/sync-all", "/netcfg/exports/1/test", "/netcfg/exports/1/sync", "/netcfg/exports/1/schedule", "/netcfg/exports/1/delete"):
            assert c2.post(path, data={"csrf_token": t2, "label": "x", "kind": "git"}).status_code == 403, path
        assert c2.get("/netcfg/exports/runs/1").status_code == 403
    ok("non-admin (Network role): page, create, test, sync, sync-all, schedule, delete, run JSON -> 403")
    login(c, "padm"); T = tok(c)
    assert c.get("/netcfg/exports").status_code == 200
    r = c.post("/netcfg/exports", data={"label": "nocsrf", "kind": "git", "repo_url": "https://h/r.git", "auth": "none"}, follow_redirects=False)
    assert r.status_code in (400, 403) and not q("SELECT id FROM cfg_export_dests"); ok("POST without CSRF token refused, nothing saved")

    # ---- Git: live export to a local bare repo
    bare = os.path.join(D, "remote.git"); subprocess.run(["git", "init", "-q", "--bare", bare], check=True)
    r = c.post("/netcfg/exports", data={"csrf_token": T, "label": "Lab bare git", "kind": "git", "repo_url": "file://" + bare, "branch": "main", "base_prefix": "net-configs", "auth": "none",
                                        "author_name": "MMIT Test", "author_email": "mmit@test.invalid"})
    G = q("SELECT * FROM cfg_export_dests WHERE label='Lab bare git'", one=True); assert G and G["sched_enabled"] == 0 and G["enabled"] == 1
    assert "Test OK" in c.post(f"/netcfg/exports/{G['id']}/test", data={"csrf_token": T}).text
    assert q("SELECT last_test_ok FROM cfg_export_dests WHERE id=?", (G["id"],), one=True)["last_test_ok"] == 1; ok("Git Test connection (ls-remote) OK, nothing pushed")
    assert subprocess.run(["git", "--git-dir", bare, "rev-parse", "-q", "--verify", "main"], capture_output=True).returncode != 0
    r = c.post(f"/netcfg/exports/{G['id']}/sync", data={"csrf_token": T}, follow_redirects=False); assert r.status_code == 303
    rid = int(r.headers["location"].split("run=")[1])
    for _ in range(100):
        if q("SELECT status FROM cfg_export_runs WHERE id=?", (rid,), one=True)["status"] != "running": break
        time.sleep(0.1)
    run = q("SELECT * FROM cfg_export_runs WHERE id=?", (rid,), one=True)
    assert run["status"] == "done" and run["exported"] == 2 and run["skipped"] == 1 and run["errors"] == 0 and run["commit_id"], run
    files = subprocess.run(["git", "--git-dir", bare, "ls-tree", "-r", "--name-only", "main"], capture_output=True, text=True).stdout.split()
    want = {"net-configs/Lab_A/fortinet/lab-fgt/2026/12/11/lab-fgt_20261211-210000_v%d.cfg" % V1, "net-configs/Lab_A/fortinet/lab-fgt/latest.cfg",
            "net-configs/Lab_B/cisco/etc_passwd/2026/12/11/etc_passwd_20261211-210000_v%d.cfg" % V2, "net-configs/Lab_B/cisco/etc_passwd/latest.cfg"}
    assert set(files) == want, files
    assert subprocess.run(["git", "--git-dir", bare, "show", "main:net-configs/Lab_A/fortinet/lab-fgt/latest.cfg"], capture_output=True, text=True).stdout == FG
    author = subprocess.run(["git", "--git-dir", bare, "log", "-1", "--format=%an <%ae>", "main"], capture_output=True, text=True).stdout.strip(); assert author == "MMIT Test <mmit@test.invalid>"
    nc = lambda: int(subprocess.run(["git", "--git-dir", bare, "rev-list", "--count", "main"], capture_output=True, text=True).stdout)
    assert nc() == 1; ok("Git Sync now: dated snapshot + latest.cfg per device under <prefix>/<site>/<vendor>/<device>, banner-only skipped, author set")
    rid2 = X.start_run(G["id"], "manual", "padm", wait=True); r2 = q("SELECT * FROM cfg_export_runs WHERE id=?", (rid2,), one=True)
    assert r2["exported"] == 0 and r2["unchanged"] == 2 and r2["errors"] == 0 and not r2["commit_id"] and nc() == 1
    ex("DELETE FROM cfg_export_state WHERE dest_id=?", (G["id"],))   # state lost: content compare still avoids an empty commit
    rid3 = X.start_run(G["id"], "manual", "padm", wait=True); r3 = q("SELECT * FROM cfg_export_runs WHERE id=?", (rid3,), one=True)
    assert r3["exported"] == 0 and r3["unchanged"] == 2 and nc() == 1; ok("idempotent re-sync: 0 exported, 2 unchanged, no new commit (also when hash state is lost)")
    FG2 = FG.replace("lab-fgt", "lab-fgt-2")
    V1b = ex("INSERT INTO cfg_versions(asset_id,ts,sha,size,body,source,who) VALUES(?,?,?,?,?,?,?)", (A1, "2026-12-12 08:30:00", "y", len(FG2), FG2, "upload", "t"))
    rid4 = X.start_run(G["id"], "manual", "padm", wait=True); r4 = q("SELECT * FROM cfg_export_runs WHERE id=?", (rid4,), one=True)
    assert r4["exported"] == 1 and r4["unchanged"] == 1 and nc() == 2
    log = subprocess.run(["git", "--git-dir", bare, "log", "--format=%s", "-p", "main", "--", "net-configs/Lab_A/fortinet/lab-fgt/latest.cfg"], capture_output=True, text=True).stdout
    assert "+ set hostname lab-fgt-2" in log and "- set hostname lab-fgt" in log
    assert "net-configs/Lab_A/fortinet/lab-fgt/2026/12/12/lab-fgt_20261212-083000_v%d.cfg" % V1b in subprocess.run(["git", "--git-dir", bare, "ls-tree", "-r", "--name-only", "main"], capture_output=True, text=True).stdout
    ok("changed device: one new commit; git log -p latest.cfg shows the diff; new dated snapshot added")
    wd = X.git_dir(G["id"]); assert os.path.isdir(os.path.join(wd, ".git")) and "remote" not in open(os.path.join(wd, ".git", "config")).read()
    ok("per-destination working repo under DATA_DIR/git-exports/<id>, remote URL not stored in .git/config")

    # ---- Git token: encrypted, never re-displayed, redacted from errors
    r = c.post("/netcfg/exports", data={"csrf_token": T, "label": "Token git", "kind": "git", "repo_url": "https://127.0.0.1:9/org/r.git", "auth": "token", "secret": TOK, "branch": "main"})
    GT = q("SELECT * FROM cfg_export_dests WHERE label='Token git'", one=True); assert GT and TOK not in (GT["secret_enc"] or "") and X.secrets_of(GT)["secret"] == TOK
    okk, msg = X.test_dest(GT["id"]); assert not okk and TOK not in msg
    rid = X.start_run(GT["id"], "manual", "padm", wait=True); rr = q("SELECT * FROM cfg_export_runs WHERE id=?", (rid,), one=True)
    assert rr["status"] == "failed" and rr["errors"] >= 1 and TOK not in (rr["error_summary"] or "")
    for path in ("/netcfg/exports", f"/netcfg/exports?edit={GT['id']}", f"/netcfg/exports/runs/{rid}"):
        assert TOK not in c.get(path).text, path
    assert "Saved — leave blank to keep" in c.get(f"/netcfg/exports?edit={GT['id']}").text
    gc = os.path.join(X.git_dir(GT["id"]), ".git", "config"); assert not os.path.exists(gc) or TOK not in open(gc).read()
    assert not any(TOK in (x["action"] or "") for x in q("SELECT action FROM audit"))
    assert not [p for p in os.listdir(tempfile.gettempdir()) if p.startswith("mmit-git-")], "temp credential dirs cleaned up"
    c.post(f"/netcfg/exports/{GT['id']}", data={"csrf_token": T, "label": "Token git", "kind": "git", "repo_url": "https://127.0.0.1:9/org/r.git", "auth": "token", "secret": "", "branch": "main"})
    assert X.secrets_of(q("SELECT * FROM cfg_export_dests WHERE id=?", (GT["id"],), one=True))["secret"] == TOK
    ok("Git token encrypted at rest, never in HTML / JSON / run errors / audit / .git/config; temp askpass dir removed; blank keeps saved secret")

    # ---- SFTP: in-process paramiko server
    SROOT = os.path.join(D, "sftp-root"); os.makedirs(SROOT)
    HK = paramiko.RSAKey.generate(2048); CK = paramiko.RSAKey.generate(2048)
    import io as _io; ck_buf = _io.StringIO(); CK.write_private_key(ck_buf); CK_PEM = ck_buf.getvalue()
    class SI(paramiko.ServerInterface):
        def check_auth_password(self, u, p): return paramiko.AUTH_SUCCESSFUL if (u, p) == ("sftpuser", "S3cret-pw-123") else paramiko.AUTH_FAILED
        def check_auth_publickey(self, u, k): return paramiko.AUTH_SUCCESSFUL if u == "sftpuser" and k.get_base64() == CK.get_base64() else paramiko.AUTH_FAILED
        def get_allowed_auths(self, u): return "password,publickey"
        def check_channel_request(self, kind, cid): return paramiko.OPEN_SUCCEEDED if kind == "session" else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED
    class H(paramiko.SFTPHandle):
        def stat(self): return paramiko.SFTPAttributes.from_stat(os.fstat(self.readfile.fileno()))
        def chattr(self, attr): return paramiko.SFTP_OK
    class FS(paramiko.SFTPServerInterface):
        def _p(self, path):
            p = os.path.realpath(os.path.join(SROOT, path.lstrip("/"))); assert p == SROOT or p.startswith(SROOT + os.sep); return p
        def canonicalize(self, path): return "/" + os.path.relpath(self._p(path), SROOT).replace(".", "") if path in (".", "") else path
        def stat(self, path):
            try: return paramiko.SFTPAttributes.from_stat(os.stat(self._p(path)))
            except OSError as e: return paramiko.SFTPServer.convert_errno(e.errno)
        lstat = stat
        def list_folder(self, path):
            try: return [paramiko.SFTPAttributes.from_stat(os.stat(os.path.join(self._p(path), n)), n) for n in os.listdir(self._p(path))]
            except OSError as e: return paramiko.SFTPServer.convert_errno(e.errno)
        def open(self, path, flags, attr):
            try: fd = os.open(self._p(path), flags, 0o644)
            except OSError as e: return paramiko.SFTPServer.convert_errno(e.errno)
            f = os.fdopen(fd, "wb" if flags & os.O_WRONLY else ("r+b" if flags & os.O_RDWR else "rb")); h = H(flags); h.filename = path; h.readfile = f; h.writefile = f; return h
        def remove(self, path):
            try: os.remove(self._p(path)); return paramiko.SFTP_OK
            except OSError as e: return paramiko.SFTPServer.convert_errno(e.errno)
        def rename(self, o, n):
            if os.path.exists(self._p(n)): return paramiko.SFTP_FAILURE
            os.rename(self._p(o), self._p(n)); return paramiko.SFTP_OK
        def posix_rename(self, o, n): os.replace(self._p(o), self._p(n)); return paramiko.SFTP_OK
        def mkdir(self, path, attr):
            try: os.mkdir(self._p(path)); return paramiko.SFTP_OK
            except OSError as e: return paramiko.SFTPServer.convert_errno(e.errno)
    ls = socket.socket(); ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); ls.bind(("127.0.0.1", 0)); ls.listen(8); SPORT = ls.getsockname()[1]
    def serve():
        while True:
            try: cn, _ = ls.accept()
            except OSError: return
            t = paramiko.Transport(cn); t.add_server_key(HK); t.set_subsystem_handler("sftp", paramiko.SFTPServer, FS)
            try: t.start_server(server=SI())
            except Exception: pass
    threading.Thread(target=serve, daemon=True).start()
    FP = X.fingerprint(HK)
    c.post("/netcfg/exports", data={"csrf_token": T, "label": "Lab SFTP", "kind": "sftp", "host": "127.0.0.1", "port": str(SPORT), "username": "sftpuser", "auth": "password",
                                    "secret": "S3cret-pw-123", "remote_dir": "/backups/mmit", "base_prefix": "cfg", "host_fp": FP})
    S = q("SELECT * FROM cfg_export_dests WHERE label='Lab SFTP'", one=True); assert S and S["port"] == SPORT and "S3cret" not in S["secret_enc"]
    okk, msg = X.test_dest(S["id"]); assert okk and FP in msg and "does not exist yet" in msg and not os.path.exists(os.path.join(SROOT, "backups")), msg
    ok("SFTP Test connection: password auth + pinned host key verified, nothing uploaded")
    rid = X.start_run(S["id"], "manual", "padm", wait=True); rr = q("SELECT * FROM cfg_export_runs WHERE id=?", (rid,), one=True)
    assert rr["status"] == "done" and rr["exported"] == 2 and rr["errors"] == 0, rr
    got = sorted(os.path.relpath(os.path.join(dp_, f), SROOT) for dp_, _d, fs in os.walk(SROOT) for f in fs)
    assert "backups/mmit/cfg/Lab_A/fortinet/lab-fgt/latest.cfg" in got and "backups/mmit/cfg/Lab_A/fortinet/lab-fgt/2026/12/12/lab-fgt_20261212-083000_v%d.cfg" % V1b in got
    assert "backups/mmit/cfg/Lab_B/cisco/etc_passwd/latest.cfg" in got and not any(g.endswith(".mmit-tmp") for g in got), got
    assert open(os.path.join(SROOT, "backups/mmit/cfg/Lab_A/fortinet/lab-fgt/latest.cfg")).read() == FG2
    rid = X.start_run(S["id"], "manual", "padm", wait=True); rr = q("SELECT * FROM cfg_export_runs WHERE id=?", (rid,), one=True); assert rr["exported"] == 0 and rr["unchanged"] == 2
    ok("SFTP Sync now: hierarchy + latest uploaded atomically (tmp + rename); re-sync 0 uploads")
    ex("UPDATE cfg_export_dests SET host_fp=? WHERE id=?", ("SHA256:" + "A" * 43, S["id"])); okk, msg = X.test_dest(S["id"]); assert not okk and "host key mismatch" in msg
    c.post(f"/netcfg/exports/{S['id']}", data={"csrf_token": T, "label": "Lab SFTP", "kind": "sftp", "host": "127.0.0.1", "port": str(SPORT), "username": "sftpuser", "auth": "key",
                                                "ssh_key": CK_PEM, "remote_dir": "/backups/key", "base_prefix": "cfg", "host_fp": ""})
    S = q("SELECT * FROM cfg_export_dests WHERE id=?", (S["id"],), one=True); assert S["auth"] == "key" and "PRIVATE KEY" not in S["key_enc"] and not q("SELECT 1 FROM cfg_export_state WHERE dest_id=?", (S["id"],))
    assert "PRIVATE KEY" not in c.get(f"/netcfg/exports?edit={S['id']}").text.replace("-----BEGIN OPENSSH PRIVATE KEY-----", "")
    rid = X.start_run(S["id"], "manual", "padm", wait=True); rr = q("SELECT * FROM cfg_export_runs WHERE id=?", (rid,), one=True); assert rr["exported"] == 2, rr
    assert os.path.exists(os.path.join(SROOT, "backups/key/cfg/Lab_A/fortinet/lab-fgt/latest.cfg"))
    ok("SFTP host-key mismatch refused; key auth works; changing the target resets hash state; key never re-displayed")

    # ---- FTP / FTPS against a recording fake
    import ftplib
    FTPFS, CALLS = {}, []
    class Fake:
        def __init__(self, *a, **k): self.tls = False; CALLS.append(("new", type(self).__name__))
        def connect(self, h, p): CALLS.append(("connect", h, p))
        def auth(self): self.tls = True; CALLS.append(("auth",))
        def prot_p(self): CALLS.append(("prot_p",))
        def login(self, u, p):
            CALLS.append(("login", u))
            if p != "Ftp-pw-456": raise ftplib.error_perm("530 Login incorrect")
        def set_pasv(self, v): CALLS.append(("pasv", v))
        def pwd(self): return "/"
        def cwd(self, d):
            if not any(k.startswith(d.rstrip("/") + "/") for k in FTPFS): raise ftplib.error_perm("550")
        def mkd(self, d): CALLS.append(("mkd", d))
        def storbinary(self, cmd, fh): FTPFS[cmd[5:]] = fh.read()
        def delete(self, p):
            if p not in FTPFS: raise ftplib.error_perm("550")
            del FTPFS[p]
        def rename(self, a, b): FTPFS[b] = FTPFS.pop(a)
        def quit(self): CALLS.append(("quit",))
    class FakeTLS(Fake): pass
    ftplib.FTP, ftplib.FTP_TLS = Fake, FakeTLS
    c.post("/netcfg/exports", data={"csrf_token": T, "label": "Lab FTPS", "kind": "ftp", "host": "ftp.example.test", "username": "ftpuser", "secret": "Ftp-pw-456",
                                    "tls_mode": "explicit", "passive": "1", "tls_verify": "1", "remote_dir": "/mmit"})
    F = q("SELECT * FROM cfg_export_dests WHERE label='Lab FTPS'", one=True); assert F["port"] == 21 and F["tls_mode"] == "explicit" and F["passive"] == 1
    okk, msg = X.test_dest(F["id"]); assert okk and "FTPS explicit TLS" in msg and ("auth",) in CALLS and ("prot_p",) in CALLS and not FTPFS
    rid = X.start_run(F["id"], "manual", "padm", wait=True); rr = q("SELECT * FROM cfg_export_runs WHERE id=?", (rid,), one=True); assert rr["exported"] == 2, rr
    assert FTPFS["/mmit/Lab_A/fortinet/lab-fgt/latest.cfg"] == FG2.encode() and "/mmit/Lab_A/fortinet/lab-fgt/2026/12/12/lab-fgt_20261212-083000_v%d.cfg" % V1b in FTPFS
    assert not any(k.endswith(".mmit-tmp") for k in FTPFS) and ("pasv", True) in CALLS
    n = len(FTPFS); X.start_run(F["id"], "manual", "padm", wait=True); assert len(FTPFS) == n
    ok("FTPS explicit TLS (AUTH TLS + PROT P, passive): Test + Sync now hierarchy + latest; re-sync uploads nothing")
    r = c.post("/netcfg/exports", data={"csrf_token": T, "label": "Plain FTP", "kind": "ftp", "host": "ftp2.example.test", "username": "u", "secret": "bad-pw-0000", "tls_mode": "plain"})
    assert "unencrypted" in r.text
    P = q("SELECT * FROM cfg_export_dests WHERE label='Plain FTP'", one=True); CALLS.clear()
    okk, msg = X.test_dest(P["id"]); assert not okk and "530" in msg and "bad-pw-0000" not in msg and ("auth",) not in CALLS and ("new", "Fake") in CALLS
    assert "Plain FTP" in c.get("/netcfg/exports").text and "clear text" in c.get("/netcfg/exports").text
    ok("Plain FTP: clear warning, no TLS, login failure reported without the password")

    # ---- Sync all, run history, audit
    r = c.post("/netcfg/exports/sync-all", data={"csrf_token": T}); assert "Started" in r.text
    for _ in range(100):
        if not any(X._lock(i).locked() for i in (G["id"], GT["id"], S["id"], F["id"], P["id"])): break
        time.sleep(0.1)
    page = c.get("/netcfg/exports").text
    for col in ("Exported", "Unchanged", "Errors", "Error summary", "Sync all enabled destinations", "Test connection", "Sync now"): assert col in page
    au = [x["action"] for x in q("SELECT action FROM audit WHERE action LIKE 'config export:%'")]
    assert any("Sync now" in a for a in au) and any("Sync all" in a for a in au) and any("created" in a for a in au) and any(re.search(r"run #\d+ dest #\d+ done", a) for a in au)
    j = c.get(f"/netcfg/exports/runs/{rid}").json(); assert {"exported", "unchanged", "errors", "duration_ms", "started", "error_summary"} <= set(j)
    ok("Sync all enabled destinations; run history (exported / unchanged / errors / duration / errors summary) + JSON; audit log entries")

    # ---- schedule OFF by default, never at startup
    assert all(d["sched_enabled"] == 0 for d in q("SELECT sched_enabled FROM cfg_export_dests"))
    calls = []; orig = X.start_run; X.start_run = lambda *a, **k: calls.append(a) or 0
    X.tick(); assert calls == []
    d = dict(q("SELECT * FROM cfg_export_dests WHERE id=?", (G["id"],), one=True)); assert X.next_run(d) is None and not X.due(d)
    c.post(f"/netcfg/exports/{G['id']}/schedule", data={"csrf_token": T, "enabled": "1", "mode": "time", "time": "02:30"})
    d = dict(q("SELECT * FROM cfg_export_dests WHERE id=?", (G["id"],), one=True)); assert d["sched_enabled"] == 1 and d["sched_time"] == "02:30"
    X.tick(); assert calls == [], "enabling never runs immediately"
    assert not X.due(d, dt.datetime(2026, 12, 15, 2, 32), started=dt.datetime(2026, 12, 15, 2, 31)), "no catch-up at startup"
    assert X.due(d, dt.datetime(2026, 12, 15, 2, 32), started=dt.datetime(2026, 12, 14))
    assert not X.due(d, dt.datetime(2026, 12, 15, 2, 50), started=dt.datetime(2026, 12, 14)), "missed window skipped"
    assert not X.due(dict(d, enabled=0), dt.datetime(2026, 12, 15, 2, 32), started=dt.datetime(2026, 12, 14)), "disabled destination never runs"
    c.post(f"/netcfg/exports/{G['id']}/schedule", data={"csrf_token": T, "mode": "interval", "hours": "6"})
    assert q("SELECT sched_enabled FROM cfg_export_dests WHERE id=?", (G["id"],), one=True)["sched_enabled"] == 0
    X.start_run = orig
    ok("schedule OFF by default; tick no-op; never at startup; missed window skipped; ON/OFF saved")

    # ---- delete cleans the working repo, leaves the remote alone
    c.post(f"/netcfg/exports/{G['id']}/delete", data={"csrf_token": T})
    assert not q("SELECT 1 FROM cfg_export_dests WHERE id=?", (G["id"],)) and not os.path.exists(X.git_dir(G["id"])) and nc() == 2
    ok("delete destination: row + hash state + working repo removed; remote history untouched")
    ls.close()
print("ALL PASS")
