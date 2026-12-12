"""Agent enrollment (tokens hashed, scoped, expiring, revocable), per-agent keys, and the SNMP add-device wizard backend."""
import hashlib, secrets, datetime as dt, ipaddress, json, asyncio
from .db import q, ex, now, conn
from . import alerts

AGENT_VERSION = "2.4.1"  # one version for every agent: Linux / macOS (agent/mmit_agent.py) and Windows (agent/mmit-agent.ps1)
SELF_UPDATE_MIN = "2.4.0"  # first agent release with the click-only agent_update job (SHA-256 verified, atomic replace)
# agent platform -> (script file, download name). api = customer push integrations: MMIT does not ship that code.
AGENT_SCRIPTS = {"macos": "mmit_agent.py", "rhel": "mmit_agent.py", "ubuntu": "mmit_agent.py", "windows": "mmit-agent.ps1"}
PLATFORMS = {"ubuntu": "Ubuntu / Debian", "rhel": "RHEL / Rocky / Alma / Fedora", "windows": "Windows (PowerShell, no Python)", "macos": "macOS", "api": "Generic API / webhook push"}
SCHEMA5 = """
CREATE TABLE IF NOT EXISTS agent_enrollments(id INTEGER PRIMARY KEY, name TEXT, platform TEXT, token_hash TEXT UNIQUE, prefix TEXT, owner_group TEXT, site TEXT,
  created TEXT, created_by TEXT, expires TEXT, max_uses INTEGER DEFAULT 1, uses INTEGER DEFAULT 0, revoked INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS agents(id INTEGER PRIMARY KEY, asset_id INTEGER, enrollment_id INTEGER, hostname TEXT, platform TEXT, os TEXT, version TEXT, key_hash TEXT UNIQUE, key_prefix TEXT,
  rotate_pending INTEGER DEFAULT 0, enrolled TEXT, last_seen TEXT, last_ip TEXT, revoked INTEGER DEFAULT 0);
"""
def init5():
    with conn() as c:
        c.executescript(SCHEMA5)
        cols = [r[1] for r in c.execute("PRAGMA table_info(assets)")]
        if "snmp_v3" not in cols: c.execute("ALTER TABLE assets ADD COLUMN snmp_v3 TEXT")
        if "caps" not in [r[1] for r in c.execute("PRAGMA table_info(agents)")]: c.execute("ALTER TABLE agents ADD COLUMN caps TEXT")

H = lambda s: hashlib.sha256(s.encode()).hexdigest()

def new_enrollment(name, platform, who, hours=24, max_uses=1, owner_group=None, site=None):
    tok = "enr_" + secrets.token_urlsafe(24)
    exp = (dt.datetime.now() + dt.timedelta(hours=hours)).replace(microsecond=0)
    eid = ex("INSERT INTO agent_enrollments(name,platform,token_hash,prefix,owner_group,site,created,created_by,expires,max_uses) VALUES(?,?,?,?,?,?,?,?,?,?)",
             (name, platform, H(tok), tok[:10], owner_group, site, now(), who, str(exp), max_uses))
    return eid, tok  # plaintext shown ONCE, only the hash is stored

def enrollment_state(e):
    if e["revoked"]: return "grey", "Revoked"
    if e["expires"] < str(dt.datetime.now()): return "grey", "Expired"
    if e["uses"] >= e["max_uses"]: return "green", "Used"
    return "yellow", "Waiting for agent"

def enroll(token, body, ip):
    e = q("SELECT * FROM agent_enrollments WHERE token_hash=?", (H((token or "").strip()),), one=True)   # tolerate CR/LF from pasted tokens
    if not e: return None, "invalid enrollment token"
    st = enrollment_state(e)[1]
    if st != "Waiting for agent": return None, f"enrollment token {st.lower()}"
    host = (body.get("hostname") or ip or "agent")[:80]; short = host.split(".")[0]
    a = q("SELECT * FROM assets WHERE lower(name)=lower(?) OR lower(name)=lower(?) OR (ip=? AND ?!='')", (host, short, body.get("ip") or "", body.get("ip") or ""), one=True)
    if a:
        from .agentless import is_appliance
        if is_appliance(a): return None, f"{a['name']} is a firewall/appliance: agents are not allowed. Use Add Device > Agentless (API / service account / SNMP)."
    typ = "Workstation" if body.get("platform") == "macos" else "Server"
    if a:
        aid = a["id"]
        if body.get("os"): ex("UPDATE assets SET os_version=? WHERE id=? AND COALESCE(os_version,'')=''", ((body.get("os") or "")[:80], aid))   # discovered-only asset: fill OS, never overwrite
    else:
        aid = ex("INSERT INTO assets(name,type,vendor,os_version,serial,ip,site,owner_group,agent_token,status) VALUES(?,?,?,?,?,?,?,?,?,?)",
                 (short.upper(), typ, body.get("vendor"), (body.get("os") or "")[:80], body.get("serial"), body.get("ip") or ip, e["site"], e["owner_group"] or "Server", secrets.token_hex(16), "unknown"))
        # single-org installs: a newly enrolled host joins the default organization at once (org-less rows are admin-only)
        ex("""UPDATE assets SET org_id=(SELECT CAST(v AS INTEGER) FROM settings WHERE k='default_org_id' AND v GLOB '[0-9]*')
              WHERE id=? AND org_id IS NULL AND (SELECT COUNT(*) FROM orgs)=1""", (aid,))
    key = "agk_" + secrets.token_urlsafe(32)
    ex("UPDATE agents SET revoked=1 WHERE asset_id=? AND revoked=0", (aid,))
    ex("INSERT INTO agents(asset_id,enrollment_id,hostname,platform,os,version,key_hash,key_prefix,enrolled,last_seen,last_ip) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
       (aid, e["id"], host, body.get("platform") or e["platform"], body.get("os"), body.get("version"), H(key), key[:10], now(), now(), ip))
    ex("UPDATE agent_enrollments SET uses=uses+1 WHERE id=?", (e["id"],))
    alerts.fire("AGENT_ENROLLED", "info", f"Agent enrolled: {host} ({ip}) → asset #{aid}")
    return {"asset_id": aid, "agent_key": key, "interval": 60}, None

def auth(key, ip=None, version=None):
    """Returns (agent row, asset_id). Falls back to legacy per-asset agent_token."""
    if not key: return None, None
    g = q("SELECT * FROM agents WHERE key_hash=?", (H(key),), one=True)
    if g:
        if g["revoked"]: return None, None
        ex("UPDATE agents SET last_seen=?, last_ip=COALESCE(?,last_ip), version=COALESCE(?,version) WHERE id=?", (now(), ip, version, g["id"])); return g, g["asset_id"]
    a = q("SELECT id FROM assets WHERE agent_token=?", (key,), one=True)
    return (None, a["id"]) if a else (None, None)

def rotate_reply(g):
    """If an admin clicked Rotate, hand the agent a new key on its next check-in; old key stops working immediately after."""
    if not g or not g["rotate_pending"]: return {}
    key = "agk_" + secrets.token_urlsafe(32)
    ex("UPDATE agents SET key_hash=?, key_prefix=?, rotate_pending=0 WHERE id=?", (H(key), key[:10], g["id"])); return {"new_agent_key": key}

# ---------------- agent self-update (0.34.0): click-only, never automatic ----------------
import os as _os, re as _re
AGENT_DIR = _os.path.join(_os.path.dirname(__file__), "..", "agent")

def ver(v):
    """'2.4.0' -> (2, 4, 0); junk or empty -> (0,). Suffixes such as '-rc1' are ignored."""
    nums = _re.findall(r"\d+", (str(v or "").split("-")[0]))[:4]
    return tuple(int(n) for n in nums) or (0,)

def script_for(platform):
    """(file name, bytes, sha256 hex) of the agent script MMIT serves for this agent platform, or None (api / unknown)."""
    f = AGENT_SCRIPTS.get((platform or "").lower())
    if not f: return None
    with open(_os.path.join(AGENT_DIR, f), "rb") as fh: data = fh.read()
    return f, data, hashlib.sha256(data).hexdigest()

def script_version(data):
    m = _re.search(rb'^(?:VERSION|\$Version) = "([0-9][0-9A-Za-z.\-]*)"', data, _re.M)
    return m.group(1).decode() if m else ""

def caps_of(g):
    try: v = json.loads(g.get("caps") or "[]")
    except (ValueError, TypeError): v = []
    return [str(x) for x in v if isinstance(x, str)] if isinstance(v, list) else []

def set_caps(gid, caps):
    if not gid or not isinstance(caps, list): return
    ex("UPDATE agents SET caps=? WHERE id=?", (json.dumps(sorted({str(c)[:40] for c in caps if isinstance(c, str)})[:20]), gid))

def update_state(g, pending=False):
    """-> (state, label, hint) for /monitoring/agents.
    current   - running AGENT_VERSION or newer
    na        - revoked, or a customer API integration (no MMIT script to update)
    pending   - an agent_update job is queued / sent
    ready     - outdated and the agent advertised the agent_update capability: 1-click remote update
    reinstall - outdated and too old for remote updates: re-run the installer once"""
    if g.get("revoked") or (g.get("platform") or "").lower() not in AGENT_SCRIPTS: return "na", "", ""
    if ver(g.get("version")) >= ver(AGENT_VERSION): return "current", "Current", ""
    lbl = f"Update available (\u2192 {AGENT_VERSION})"
    if pending: return "pending", lbl, "Update queued: the agent picks it up on its next check-in (about a minute)"
    if "agent_update" in caps_of(g) or ver(g.get("version")) >= ver(SELF_UPDATE_MIN):
        return "ready", lbl, "Remote update ready: 1-click update over the agent's outbound HTTPS 443 check-in (SHA-256 verified)"
    return "reinstall", lbl, f"Re-run installer once to enable 1-click remote updates (agent {g.get('version') or '?'} predates the self-update handler added in {SELF_UPDATE_MIN})"

# ---------------- SNMP wizard ----------------
SYS = {"sysDescr": "1.3.6.1.2.1.1.1.0", "sysObjectID": "1.3.6.1.2.1.1.2.0", "sysName": "1.3.6.1.2.1.1.5.0", "sysLocation": "1.3.6.1.2.1.1.6.0"}
ENT_SERIAL, ENT_MODEL = "1.3.6.1.2.1.47.1.1.1.1.11", "1.3.6.1.2.1.47.1.1.1.1.13"
ENTERPRISE = {"25461": "Palo Alto Networks", "9": "Cisco", "2636": "Juniper", "26866": "Gigamon", "3375": "F5", "6876": "VMware", "12356": "Fortinet", "30065": "Arista", "8072": "Net-SNMP (Linux)", "311": "Microsoft"}
TYPES = {"Palo Alto Networks": "Firewall", "Fortinet": "Firewall", "F5": "Load Balancer", "VMware": "Hypervisor", "Gigamon": "Packet Broker", "Juniper": "Router", "Cisco": "Switch", "Arista": "Switch"}

def snmp_auth_obj(cfg):
    """SNMPv3 USM only. v2c, MD5, DES, and noAuthNoPriv are rejected."""
    from .snmpv3 import snmp_auth_obj as _v3
    return _v3(cfg)

async def snmp_identify(ip, cfg, timeout=2):
    from pysnmp.hlapi.v3arch.asyncio import get_cmd, walk_cmd, SnmpEngine, UdpTransportTarget, ContextData, ObjectType, ObjectIdentity
    eng = SnmpEngine(); tgt = await UdpTransportTarget.create((ip, 161), timeout=timeout, retries=0); au = snmp_auth_obj(cfg)
    err, st, _, binds = await get_cmd(eng, au, tgt, ContextData(), *[ObjectType(ObjectIdentity(o)) for o in SYS.values()])
    if err or st: raise RuntimeError(str(err or st.prettyPrint()))
    d = {k: str(b[1]) for k, b in zip(SYS, binds)}
    for col, oid in (("serial", ENT_SERIAL), ("model", ENT_MODEL)):
        async for e, s, i, bs in walk_cmd(eng, au, tgt, ContextData(), ObjectType(ObjectIdentity(oid)), lexicographicMode=False):
            if e or s: break
            v = next((str(b[1]) for b in bs if str(b[1]).strip()), None)
            if v: d[col] = v; break
    return classify(d)

def classify(d):
    oid = d.get("sysObjectID", ""); ent = oid.split("1.3.6.1.4.1.")[-1].split(".")[0] if "1.3.6.1.4.1." in oid else ""
    v = ENTERPRISE.get(ent) or next((n for n in ENTERPRISE.values() if n.split()[0].lower() in d.get("sysDescr", "").lower()), None)
    d["vendor"] = v; d["type"] = TYPES.get(v, "Server" if v in ("Net-SNMP (Linux)", "Microsoft") else "Network")
    return d

def expand(target, limit=256):
    target = target.strip()
    if "/" in target: return [str(h) for h in list(ipaddress.ip_network(target, strict=False).hosts())[:limit]]
    if "-" in target:
        a, b = target.split("-"); a = ipaddress.ip_address(a.strip())
        b = ipaddress.ip_address(b.strip()) if "." in b else ipaddress.ip_address(str(a).rsplit(".", 1)[0] + "." + b.strip())
        return [str(ipaddress.ip_address(i)) for i in range(int(a), min(int(b), int(a) + limit - 1) + 1)]
    return [str(ipaddress.ip_address(target))]

async def sweep_targets(ips, cfg):
    sem = asyncio.Semaphore(32)
    async def one(ip):
        async with sem:
            try: return ip, await snmp_identify(ip, cfg), None
            except Exception as e: return ip, None, f"{type(e).__name__}: {str(e)[:80]}"
    return await asyncio.gather(*[one(i) for i in ips])

def save_device(ip, d, cfg, owner_group=None, site=None):
    from .cloud import enc
    a = q("SELECT * FROM assets WHERE ip=?", (ip,), one=True)
    name = (d.get("sysName") or ip).split(".")[0].upper()
    from . import snmpv3 as _v3
    v3 = _v3.encrypt(cfg) if cfg else None
    if a:
        ex("""UPDATE assets SET vendor=COALESCE(vendor,?), model=COALESCE(model,?), serial=COALESCE(serial,?), os_version=COALESCE(os_version,?), snmp_community=NULL, snmp_v3=?, snmp_needs_v3=0 WHERE id=?""",
           (d.get("vendor"), d.get("model"), d.get("serial"), d.get("sysDescr", "")[:80], v3, a["id"])); return a["id"], False
    return ex("INSERT INTO assets(name,type,vendor,model,os_version,serial,ip,site,owner_group,snmp_community,snmp_v3,agent_token,status,snmp_needs_v3) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,0)",
              (name, d.get("type"), d.get("vendor"), d.get("model"), d.get("sysDescr", "")[:80], d.get("serial"), ip, site or d.get("sysLocation"), owner_group or "Network", None, v3, secrets.token_hex(16), "unknown")), True

def snippets(server_ip, cfg):
    c = cfg.get("community") or "<community>"; u = cfg.get("user") or "mmit"; ap = cfg.get("auth_proto") or "SHA"; pp = cfg.get("priv_proto") or "AES"
    v3 = True  # SNMPv3 only; v2c snippets are no longer offered
    A, P = "<authpass>", "<privpass>"
    return {
     "Palo Alto (PAN-OS)": (f"""set deviceconfig system snmp-setting access-setting version v3 views mmit view all oid 1.3.6.1 option include mask 0xf0
set deviceconfig system snmp-setting access-setting version v3 users {u} view mmit authpwd {A} privpwd {P}
set deviceconfig system service disable-snmp no
set deviceconfig system permitted-ip {server_ip}
commit
# PAN-OS 10.x uses SHA / AES-128 for v3""" if v3 else f"""set deviceconfig system snmp-setting access-setting version v2c snmp-community-string {c}
set deviceconfig system service disable-snmp no
set deviceconfig system permitted-ip {server_ip}
commit
# Mgmt interface profile must allow SNMP. Prefer v3 for STIG compliance."""),
     "Cisco IOS / IOS-XE": (f"""ip access-list standard MMIT-SNMP
 permit host {server_ip}
snmp-server view MMIT iso included
snmp-server group MMIT v3 priv read MMIT access MMIT-SNMP
snmp-server user {u} MMIT v3 auth {ap.lower().replace('sha256','sha-2 256')} {A} priv {'aes 128' if pp=='AES' else pp.lower()} {P}
end
write memory""" if v3 else f"""ip access-list standard MMIT-SNMP
 permit host {server_ip}
snmp-server community {c} RO MMIT-SNMP
end
write memory"""),
     "Cisco NX-OS": (f"""snmp-server user {u} network-operator auth {ap.lower()} {A} priv aes-128 {P}
snmp-server user {u} use-ipv4acl MMIT-SNMP
ip access-list MMIT-SNMP
  permit udp {server_ip}/32 any eq snmp
copy running-config startup-config""" if v3 else f"""ip access-list MMIT-SNMP
  permit udp {server_ip}/32 any eq snmp
snmp-server community {c} group network-operator
snmp-server community {c} use-ipv4acl MMIT-SNMP
copy running-config startup-config"""),
     "Juniper (Junos)": (f"""set snmp v3 usm local-engine user {u} authentication-{ap.lower()} authentication-password "{A}"
set snmp v3 usm local-engine user {u} privacy-aes128 privacy-password "{P}"
set snmp v3 vacm security-to-group security-model usm security-name {u} group ITOPS
set snmp v3 vacm access group MMIT default-context-prefix security-model usm security-level privacy read-view all
set snmp view all oid .1 include
commit""" if v3 else f"""set snmp community {c} authorization read-only
set snmp community {c} clients {server_ip}/32
commit"""),
     "Gigamon (GigaVUE-OS)": (f"""snmp-server user {u} v3 enable
snmp-server user {u} v3 auth {ap.lower()} {A} priv aes-128 {P}
snmp-server enable
write memory""" if v3 else f"""snmp-server community {c} ro
snmp-server enable
write memory
# Or GigaVUE-FM: Settings > SNMP"""),
     "F5 BIG-IP (tmsh)": (f"""tmsh modify sys snmp allowed-addresses add {{ {server_ip} }}
tmsh modify sys snmp users add {{ {u} {{ username {u} auth-protocol {ap.lower()} auth-password {A} privacy-protocol aes privacy-password {P} security-level auth-privacy access ro }} }}
tmsh save sys config""" if v3 else f"""tmsh modify sys snmp allowed-addresses add {{ {server_ip} }}
tmsh modify sys snmp communities add {{ itops {{ community-name {c} source {server_ip} access ro }} }}
tmsh save sys config"""),
     "VMware ESXi (esxcli)": (f"""esxcli system snmp set --authentication {ap} --privacy {pp.replace('AES','AES128')}
esxcli system snmp hash --auth-hash {A} --priv-hash {P} --raw-secret
esxcli system snmp set --users {u}/<auth-hash>/<priv-hash>/priv
esxcli system snmp set --enable true
esxcli network firewall ruleset set --ruleset-id snmp --allowed-all false
esxcli network firewall ruleset allowedip add --ruleset-id snmp --ip-address {server_ip}""" if v3 else f"""esxcli system snmp set --communities {c}
esxcli system snmp set --enable true
esxcli network firewall ruleset set --ruleset-id snmp --allowed-all false
esxcli network firewall ruleset allowedip add --ruleset-id snmp --ip-address {server_ip}"""),
    }


def refresh_os(aid, os_name):
    """Every check-in: keep the agent's OS string current (upgrades, first report after a discovered-only asset).
    The asset's OS field follows it when empty or when it still holds what the agent reported before; a value an
    engineer typed by hand is left alone."""
    os_name = (os_name or "").strip()[:80]
    if not os_name: return
    g = q("SELECT id, os FROM agents WHERE asset_id=? AND revoked=0 ORDER BY id DESC LIMIT 1", (aid,), one=True)
    prev = (g or {}).get("os") or ""
    if g and prev != os_name: ex("UPDATE agents SET os=? WHERE id=?", (os_name, g["id"]))
    try:
        from .p4 import cmdbsync
        a = q("SELECT os_version FROM assets WHERE id=?", (aid,), one=True) or {}
        cur = (a.get("os_version") or "").strip()
        # 0.32.0: an OS upgrade replaces the auto-populated value (agent's earlier report or the last value automation wrote); typed values stay
        inv = ((q("SELECT os_name FROM asset_patch_status WHERE asset_id=?", (aid,), one=True) or {}).get("os_name") or "").strip()
        same_release = bool(inv) and cur.startswith(inv) and os_name.startswith(inv)   # inventory wrote a richer string for this same OS: keep it
        if cur != os_name and not cur.startswith(os_name + " ") and not same_release and cmdbsync.is_auto(aid, "os_version", cur, (prev,)):
            cmdbsync.set_field(aid, "os_version", os_name, "agent", True)
        return
    except Exception:
        pass
    ex("UPDATE assets SET os_version=? WHERE id=? AND (COALESCE(os_version,'')='' OR os_version=?) AND COALESCE(os_version,'')!=?", (os_name, aid, prev, os_name))
