"""Network-device patching (firewalls, switches, routers, load balancers): baselines, patch groups / rings, upgrade plans with
pre-flight + post-flight checklists, step-by-step runbooks and compliance reports. Sits beside Server patching (patching.py).

MMIT never pushes firmware or reboots a network device on its own. Palo Alto PAN-OS / Panorama plans can also be EXECUTED over the XML
API by an operator once every gate passes (panos_upgrade.py); FortiGate plans over the FortiOS REST API (fortigate_upgrade.py). A plan is a tracked, approval-gated record: an operator approves it
(optionally tied to an ITIL change), works the vendor runbook on the device, ticks the checks and records the outcome. Current versions come
live from the CMDB (assets.os_version, filled by SNMP / API / SSH collection or typed by hand).

Guardrails:
- Panorama first: a Palo Alto firewall managed by a Panorama in the CMDB may never be planned above that Panorama's PAN-OS version
  (the Panorama must run an equal or higher version than every firewall it manages). Plans that would break this are blocked.
- Transitions are gated: approve (guardrail must pass) -> start (every pre-flight check ticked) -> complete (every post-flight check ticked)
  or roll back (rollback notes required). Every step lands in the plan's audit trail and the global audit log."""
import csv, io, json, re
from fastapi import APIRouter, Request, Depends, HTTPException, Form
from fastapi.responses import HTMLResponse, Response, PlainTextResponse
from ..db import q, ex, now, conn
from ..main import user, require, render, audit
from ..main_p2 import go
from . import tenancy as ten

router = APIRouter()
SCHEMA = """
CREATE TABLE IF NOT EXISTS network_patch_baselines(id INTEGER PRIMARY KEY, org_id INTEGER, vendor TEXT NOT NULL, model TEXT DEFAULT '',
  target_version TEXT NOT NULL, min_version TEXT DEFAULT '', advisory TEXT DEFAULT '', updated_at TEXT, who TEXT);
CREATE TABLE IF NOT EXISTS network_patch_groups(id INTEGER PRIMARY KEY, org_id INTEGER, name TEXT NOT NULL, description TEXT DEFAULT '',
  ring TEXT DEFAULT 'Lab', maint_window TEXT DEFAULT '', created TEXT, updated TEXT, who TEXT);
CREATE TABLE IF NOT EXISTS network_patch_group_members(group_id INTEGER, asset_id INTEGER, PRIMARY KEY(group_id, asset_id));
CREATE TABLE IF NOT EXISTS network_patch_managers(asset_id INTEGER PRIMARY KEY, manager_asset_id INTEGER, who TEXT, ts TEXT);
CREATE TABLE IF NOT EXISTS network_patch_plans(id INTEGER PRIMARY KEY, org_id INTEGER, asset_id INTEGER NOT NULL, group_id INTEGER, vendor TEXT,
  current_version TEXT, target_version TEXT, change_id INTEGER, status TEXT DEFAULT 'planned', blocked_reason TEXT DEFAULT '',
  preflight_json TEXT DEFAULT '{}', postflight_json TEXT DEFAULT '{}', rollback_notes TEXT DEFAULT '', notes TEXT DEFAULT '',
  created TEXT, updated TEXT, who TEXT, approved_by TEXT, approved_at TEXT, started_at TEXT, finished_at TEXT);
CREATE TABLE IF NOT EXISTS network_patch_audit(id INTEGER PRIMARY KEY, plan_id INTEGER, ts TEXT, who TEXT, action TEXT);
CREATE INDEX IF NOT EXISTS idx_netpatch_plans_asset ON network_patch_plans(asset_id, status);
CREATE INDEX IF NOT EXISTS idx_netpatch_audit_plan ON network_patch_audit(plan_id);
"""

# Vendors (alphabetical by label). Each key: label, detection regex over vendor + model + OS + type, checklist family.
VENDORS = {
    "arista": ("Arista", r"arista|\beos\b", "switch"),
    "aruba": ("Aruba", r"aruba|aos-?cx", "switch"),
    "checkpoint": ("Check Point", r"check ?point|gaia", "firewall"),
    "cisco_asa": ("Cisco ASA", r"\basa\b|adaptive security", "firewall"),
    "cisco_ftd": ("Cisco FTD", r"firepower|\bftdv?\b", "firewall"),
    "cisco_iosxe": ("Cisco IOS-XE", r"ios[- ]?xe|catalyst|\bc8\d{3}|\bisr\b|\basr\b|\bcisco\b", "router"),
    "f5": ("F5 BIG-IP", r"\bf5\b|big-?ip", "adc"),
    "fortigate": ("FortiGate", r"forti(gate|os|net)", "firewall"),
    "junos": ("Juniper Junos", r"juniper|junos|\bsrx|\bex\d{4}|\bmx\d", "router"),
    "mikrotik": ("MikroTik", r"mikrotik|routeros|\bchr\b", "router"),
    "panorama": ("Palo Alto Panorama", r"panorama", "manager"),
    "panos": ("Palo Alto PAN-OS", r"palo ?alto|pan-?os|\bpa-\d", "firewall"),
    "pfsense": ("pfSense", r"pfsense|netgate", "firewall"),
    "ubiquiti": ("Ubiquiti", r"ubiquiti|unifi|edgerouter|\budm\b", "router"),
    "vyos": ("VyOS", r"vyos|vyatta", "router"),
}
VENDOR_ORDER = sorted(VENDORS, key=lambda k: VENDORS[k][0].lower())
# Detection precedence: specific products before the generic Cisco / Palo Alto matches.
DETECT_ORDER = ("panorama", "panos", "cisco_ftd", "cisco_asa", "checkpoint", "fortigate", "f5", "pfsense", "vyos", "mikrotik", "junos",
                "arista", "aruba", "ubiquiti", "cisco_iosxe")
RINGS = ("Lab", "Non-Prod", "Prod-Secondary", "Prod-Primary")      # rollout order, not alphabetical on purpose
STATUSES = ("planned", "approved", "in_progress", "completed", "rolled_back", "blocked")
COMPLIANCE = ("Behind Baseline", "Compliant", "No Baseline", "Unknown Version", "Update Available")
NET_TYPES = re.compile(r"firewall|switch|router|network|load ?balancer|adc|wireless|wlc|access point|\bap\b|vpn|gateway|panorama|appliance", re.I)

VIEW = ("Network", "ISSO", "Server", "Auditor", "PM")
WRITE = ("Network",)
BASELINE_WRITE = ("Network", "ISSO")


def _s(v, n=200): return str(v if v is not None else "").strip()[:n]


# ---------------------------------------------------------------- versions + vendors (pure)
VER_RE = re.compile(r"(\d+(?:\.\d+)+(?:[\w.\-()]*)?|\d+[A-Za-z]\d[\w.\-]*)")


def extract_version(text):
    """First firmware / OS version in a CMDB string: 'PAN-OS 11.1.4-h7' -> '11.1.4-h7', 'FortiOS v7.4.3 build2573' -> '7.4.3',
    'Junos 22.4R3-S2' -> '22.4R3-S2'. '' when there is none."""
    t = re.sub(r"(?i)\bbuild\s*\d+", "", str(text or ""))
    t = re.sub(r"(?i)\bkernel\b.*$", "", t)
    m = VER_RE.search(t)
    return m.group(1).rstrip(".-(") if m else ""


def ver_key(v):
    """Comparable tuple: every number in order, a letter suffix ('17.9.4a') sorts after the plain release. ('',) for no digits."""
    v = extract_version(v) or str(v or "")
    parts = re.findall(r"\d+|[A-Za-z]+", v)
    out = []
    for p in parts:
        if p.isdigit(): out.append((1, int(p)))
        elif p.lower() not in ("r", "s", "h", "v", "x", "d", "f", "build", "mr", "rc"): out.append((0, ord(p[0].lower())))
    while len(out) > 1 and out[-1] == (1, 0): out.pop()   # 10.2 == 10.2.0
    return tuple(out) if out else None


def ver_cmp(a, b):
    ka, kb = ver_key(a), ver_key(b)
    if ka is None or kb is None: return None
    return (ka > kb) - (ka < kb)


def detect_vendor(a):
    hay = " ".join(str(a.get(k) or "") for k in ("vendor", "model", "os_version", "type", "name")).lower()
    for k in DETECT_ORDER:
        if re.search(VENDORS[k][1], hay): return k
    return None


def is_network(a):
    if re.search(r"server|virtual machine|\bvm\b|workstation|laptop|desktop", str(a.get("type") or ""), re.I) and not NET_TYPES.search(str(a.get("type") or "")):
        return False
    return bool(detect_vendor(a)) or bool(NET_TYPES.search(str(a.get("type") or "")))


def pick_baseline(vendor, model, baselines):
    """Most specific match: a baseline whose model text is in the asset model beats the vendor-wide one (model '')."""
    cands = [b for b in baselines if b["vendor"] == vendor and (not b.get("model") or b["model"].lower() in (model or "").lower())]
    return sorted(cands, key=lambda b: (-len(b.get("model") or ""), b["id"]))[0] if cands else None


def compliance(current, baseline):
    if not baseline: return "No Baseline"
    if not current or ver_key(current) is None: return "Unknown Version"
    if baseline.get("min_version") and ver_cmp(current, baseline["min_version"]) == -1: return "Behind Baseline"
    c = ver_cmp(current, baseline["target_version"])
    if c is None: return "Unknown Version"
    return "Compliant" if c >= 0 else "Update Available"


# ---------------------------------------------------------------- checklists + runbooks (pure)
COMMON_PRE = [("backup", "Running config backup taken and verified in MMIT Config backups (restorable copy, not older than the change window)"),
              ("change", "Change approved (ITIL change linked or operator approval recorded) and maintenance window confirmed"),
              ("console", "Out-of-band / console access tested in case the management interface does not come back"),
              ("notes", "Vendor release notes and upgrade path read (intermediate versions, known issues, resolved advisories)"),
              ("rollback", "Rollback image / previous partition / snapshot available and noted in the plan")]
FAMILY_PRE = {
    "adc": [("ha", "HA pair: upgrade the standby unit first, fail over, then the former active"), ("ucs", "UCS archive saved off-box")],
    "firewall": [("ha", "HA pair: upgrade the passive / secondary peer first, fail over, then the former active"),
                 ("content", "Licenses valid and dynamic content (threat / AV / app signatures) current before the upgrade"),
                 ("sessions", "Baseline captured: session count, VPN tunnels up, routing neighbors")],
    "manager": [("first", "Manager upgraded before any device it manages (it must run an equal or higher version)"),
                ("logs", "Log collector / disk space checked; managed-device connectivity baseline captured")],
    "router": [("ha", "Redundant peer / VRRP / HSRP standby upgraded first"), ("neighbors", "Baseline captured: BGP / OSPF neighbors, interface and route counts")],
    "switch": [("stack", "Stack / MLAG / VSX members planned one at a time (secondary first)"), ("neighbors", "Baseline captured: port up count, LLDP / CDP neighbors, spanning tree root")],
}
COMMON_POST = [("version", "Device reports the target version (CMDB updated)"),
               ("health", "Health normal: CPU, memory, disk, fans / power; monitoring green"),
               ("backup", "Fresh post-upgrade config backup taken in MMIT Config backups")]
FAMILY_POST = {
    "adc": [("pools", "Virtual servers and pools up; HA in sync")],
    "firewall": [("traffic", "Sessions, VPN tunnels and routing neighbors back to the baseline"), ("ha", "HA peers in sync on the same version")],
    "manager": [("managed", "Every managed device connected and in sync; push / commit test OK")],
    "router": [("routing", "BGP / OSPF neighbors and route counts back to the baseline")],
    "switch": [("ports", "Port up count and neighbors back to the baseline; no new spanning tree root")],
}
VENDOR_STEPS = {
    "arista": ["copy the new SWI to flash: (verify md5)", "install source flash:<image> (or boot system flash:<image>)", "write memory; reload (MLAG: one peer at a time, wait for MLAG active)"],
    "aruba": ["copy the image to the secondary partition (AOS-CX: copy tftp/sftp ... secondary)", "boot system secondary (VSX: vsx update-software)", "verify show version / show vsx status"],
    "checkpoint": ["Take a Gaia snapshot (add snapshot) and export it", "CPUSE: installer import / installer verify / installer upgrade <package>", "Upgrade the Security Management first, then gateways; install policy and verify"],
    "cisco_asa": ["copy the ASA image (and ASDM) to disk0: and verify /md5", "boot system disk0:/<image> (keep the old image listed second); write memory", "Failover pair: upgrade standby, no failover active, then the other unit; reload"],
    "cisco_ftd": ["Upload the upgrade package in FMC / FDM and run the readiness check", "Deploy pending changes first; upgrade standby HA unit, then active", "Verify version, deploy succeeds and health monitor is green"],
    "cisco_iosxe": ["copy the .bin to bootflash: and verify /md5", "install add file bootflash:<image> activate commit (install mode)", "Verify show version / show install summary; remove inactive packages after sign-off"],
    "f5": ["Save a UCS archive and copy it off the device", "Import the ISO; install to an unused boot volume (tmsh install sys software image <iso> volume HD1.x)", "Upgrade standby, switch boot location, fail over, then the other unit; verify sync"],
    "fortigate": ["Back up the config (execute backup config)", "Follow the FortiOS upgrade path tool for intermediate versions", "Upload the firmware (GUI System > Firmware or execute restore image); HA uninterruptible upgrade upgrades secondaries first"],
    "junos": ["request system snapshot (save the current image)", "request system software add <package> no-copy (validate)", "request system reboot (chassis cluster: secondary node first, ISSU only where supported)"],
    "mikrotik": ["Export the config (/export file=pre-upgrade) and save a binary backup", "Set the update channel; /system package update download", "/system reboot; then /system routerboard upgrade and reboot again for firmware"],
    "panorama": ["Export the Panorama config bundle and device-state for managed firewalls", "Install the latest content first; download the base image (x.y.0) when changing feature release, then the target release",
                 "request system software install version <target>; request restart system", "Verify every managed firewall and Log Collector reconnects BEFORE upgrading any firewall"],
    "panos": ["Export named config snapshot + device state", "Install required content / dynamic updates first; download the base image (x.y.0) when changing feature release, then the target release",
              "HA: suspend and upgrade the passive peer first, then fail over; request system software install version <target>; request restart system"],
    "pfsense": ["Back up config.xml (Diagnostics > Backup & Restore) and take a VM snapshot / ZFS boot environment", "System > Update: pick the target branch; run the upgrade from the console or GUI", "Verify packages reinstalled, gateways and VPNs up"],
    "ubiquiti": ["Back up the controller / device config", "Upgrade the controller (UniFi Network) first, then devices one at a time", "Verify adoption and device status after each reboot"],
    "vyos": ["Save the config (save /config/pre-upgrade.boot)", "add system image <url or file> (the old image stays selectable)", "reboot; verify; set system image default-boot to roll back if needed"],
}


# Execution support + limitations per vendor (shown alphabetically on /netpatch). live = MMIT can run the upgrade over the vendor API.
VENDOR_EXEC = {
    "arista": ("Runbook + compliance", "No automated upgrade; vEOS / cEOS lab images and EOS licensing limit live testing."),
    "aruba": ("Runbook + compliance", "No automated upgrade; AOS-CX simulator only (no live lab hardware)."),
    "checkpoint": ("Runbook + compliance", "No automated upgrade; Gaia / CPUSE needs a licensed management server (trial limits)."),
    "cisco_asa": ("Runbook + compliance", "No automated upgrade; ASAv licensing / throughput limits."),
    "cisco_ftd": ("Runbook + compliance", "No automated upgrade; FMC / FDM evaluation licenses limit upgrade packages."),
    "cisco_iosxe": ("Runbook + compliance", "No automated upgrade; images need a Cisco software entitlement."),
    "f5": ("Runbook + compliance", "No automated upgrade; BIG-IP VE trial / lab licenses limit ISO access."),
    "fortigate": ("Live REST API pre-flight + gated upgrade / downgrade + runbook", "Read-only pre-flight (status, firmware, HA sync, resources, hashed config backup); typed UPGRADE / DOWNGRADE; FortiGuard images need FortiCare support (VM trial cannot upgrade)."),
    "junos": ("Runbook + compliance", "No automated upgrade; vSRX / vMX evaluation licenses limit images."),
    "mikrotik": ("Runbook + compliance", "No automated upgrade; CHR free license is speed-limited."),
    "panorama": ("Live XML API execution + runbook", "Dry-run pre-flight, hop planner, gated upgrade / downgrade on its own API; never below a managed firewall."),
    "panos": ("Live XML API execution + runbook", "Standalone: its own API. Panorama-managed: only through its Panorama (Panorama first)."),
    "pfsense": ("Runbook + compliance", "No automated upgrade; upgrades run from the console / GUI."),
    "ubiquiti": ("Simulated / runbook only", "MMIT never connects to UniFi / Ubiquiti gear to upgrade it; tracking and runbook only."),
    "vyos": ("Runbook + compliance", "No automated upgrade; rolling-release images (LTS needs a subscription)."),
}


VENDOR_DETAIL = {
    "arista": {
        "pre": ["show version", "dir flash:", "show boot-config", "verify /md5 flash:<image>.swi   (compare with the vendor MD5)",
                "show mlag   (MLAG peers: state active, peer-link up)", "show redundancy status   (dual supervisors)",
                "copy running-config flash:pre-upgrade.cfg   (and copy it off-box)", "show ip bgp summary", "show ip ospf neighbor"],
        "seq": ["Stage the new .swi on flash: (copy <url> flash:) and verify its MD5.",
                "install source flash:<image>.swi   (sets the boot image; or: configure ; boot system flash:<image>.swi ; write memory)",
                "show boot-config   (software image points to the new .swi)",
                "MLAG: upgrade one peer at a time; reload it, wait for 'show mlag' = active and the peer-link up before the other peer.",
                "reload   (dual supervisors: standby supervisor first where the release supports hitless upgrades)."],
        "post": ["show version", "show boot-config", "show mlag", "show interfaces status", "show ip bgp summary", "show ip ospf neighbor", "show spanning-tree"],
        "rollback": ["configure", "boot system flash:<previous-image>.swi", "write memory", "reload"],
        "limits": "No automated upgrade. vEOS-lab / cEOS-lab images are lab-only; EOS images and support need an Arista entitlement."},
    "aruba": {
        "pre": ["show version", "show images   (primary / secondary banks)", "show system", "show vsx status   (VSX pairs: ISL and keepalive up, in sync)",
                "copy running-config tftp://<server>/pre-upgrade.cfg", "dir"],
        "seq": ["copy tftp://<server>/<image>.swi secondary   (or sftp / usb)", "Standalone: boot system secondary",
                "VSX pair: vsx update-software boot-bank secondary   (upgrades the secondary member first, then the primary)", "Verify with show version and show vsx status."],
        "post": ["show version", "show images", "show vsx status", "show lldp neighbor-info", "show interface brief", "show spanning-tree"],
        "rollback": ["boot system primary   (boot the bank that still holds the previous image)"],
        "limits": "No automated upgrade. The AOS-CX simulator has no real boot banks; no live AOS-CX hardware in the lab."},
    "checkpoint": {
        "pre": ["clish -c 'show version all'", "cpinfo -y all", "df -h   (free space on / and /var/log)", "cplic print", "fw stat",
                "cphaprob state   (cluster members: Active / Standby / Ready)", "add snapshot pre-upgrade desc 'before upgrade'", "show snapshots"],
        "seq": ["Take a Gaia snapshot (above) and export it off the appliance.",
                "CPUSE (Gaia clish): installer import <package> ; installer verify <package> ; installer upgrade <package>",
                "Or a Blink image (Central Deployment) from the Security Management / SmartConsole for supported jumps.",
                "Order: Security Management Server first, then Log Servers, then gateways (cluster: standby member first, then fail over).",
                "Re-install the policy on the upgraded gateways."],
        "post": ["clish -c 'show version all'", "fw stat", "cphaprob state", "cphaprob -a if", "cpstat os -f all"],
        "rollback": ["CPUSE: installer uninstall <package>   (where the package supports uninstall)", "Or revert the Gaia snapshot: set snapshot revert <snapshot-name>",
                     "Or restore a backup: clish -c 'restore backup' / Gaia Portal Maintenance > System Backup"],
        "limits": "No automated upgrade. CPUSE packages and Blink images come from the Check Point User Center (active support contract); evaluation licenses are time-limited."},
    "cisco_asa": {
        "pre": ["show version", "show inventory", "dir disk0:", "verify /md5 disk0:/<image>.bin", "show failover   (primary / secondary, Active / Standby Ready)",
                "show running-config | include boot system", "show vpn-sessiondb summary", "show crypto ipsec sa", "show route summary", "copy running-config disk0:pre-upgrade.cfg"],
        "seq": ["Copy the ASA image (and matching ASDM) to disk0: and verify the MD5.",
                "configure terminal ; boot system disk0:/<new-image>.bin ; boot system disk0:/<old-image>.bin   (old image stays listed second)",
                "asdm image disk0:/<asdm>.bin ; write memory", "Failover pair: the standby unit reloads first; then 'no failover active' on the active unit and reload it.", "reload"],
        "post": ["show version", "show failover", "show crypto isakmp sa", "show crypto ipsec sa", "show route summary", "show conn count"],
        "rollback": ["configure terminal", "no boot system disk0:/<new-image>.bin", "boot system disk0:/<old-image>.bin", "write memory", "reload"],
        "limits": "No automated upgrade. ASA software downloads need a Cisco support entitlement; ASAv has license / throughput tiers."},
    "cisco_ftd": {
        "pre": ["FMC: Devices > Device Upgrade (or System > Updates): run the Readiness Check on the device", "show version", "show managers", "show failover", "df -h", "show vpn-sessiondb summary"],
        "seq": ["Upgrade the manager first: FMC (or cdFMC) before any FTD it manages; FDM-managed devices upgrade themselves.", "Deploy all pending changes before starting.",
                "Upload the upgrade package, run the readiness check, then start the upgrade.",
                "HA pair: the standby unit is upgraded first, then the active unit (FMC orchestrates the switchover).", "Deploy changes after the upgrade and confirm the health monitor is green."],
        "post": ["show version", "show managers", "show failover", "show route summary", "show vpn-sessiondb summary"],
        "rollback": ["FMC: Devices > Device Upgrade > Revert upgrade (supported releases); otherwise reimage the previous version and restore the backup."],
        "limits": "No automated upgrade. FMC / FTDv evaluation licenses limit upgrade packages and are time-limited."},
    "cisco_iosxe": {
        "pre": ["show version", "show install summary   (install mode vs bundle mode)", "show boot", "dir bootflash:", "verify /md5 bootflash:<image>.bin",
                "show redundancy   (dual RP / SSO)", "show standby brief   (HSRP)", "show ip bgp summary", "show ip ospf neighbor", "copy running-config bootflash:pre-upgrade.cfg"],
        "seq": ["Copy the .bin to bootflash: and verify the MD5.", "Install mode (recommended): install add file bootflash:<image>.bin activate commit   (prompts for the reload)",
                "Bundle mode: configure terminal ; no boot system ; boot system bootflash:<image>.bin ; write memory ; reload",
                "ISSU (dual RP / stack, where the release pair supports it): install add file bootflash:<image>.bin activate issu commit", "After sign-off: install remove inactive"],
        "post": ["show version", "show install summary", "show redundancy", "show ip bgp summary", "show ip ospf neighbor", "show ip interface brief"],
        "rollback": ["install rollback to committed <rollback-point>   (install mode)", "Bundle mode: boot system bootflash:<old-image>.bin ; write memory ; reload"],
        "limits": "No automated upgrade. IOS-XE images need a Cisco software entitlement; virtual platforms (C8000V, CSR1000v) need a throughput license."},
    "f5": {
        "pre": ["tmsh show sys version", "tmsh list sys software status", "tmsh show sys failover", "tmsh show cm sync-status", "df -h",
                "tmsh save sys ucs /var/local/ucs/pre-upgrade.ucs   (copy it off the device)", "tmsh show ltm virtual", "tmsh show sys license"],
        "seq": ["Save the UCS archive and copy it off-box.", "Import the ISO and install it into an inactive boot volume: tmsh install sys software image <iso> volume HD1.2 create-volume",
                "HA pair: install on the standby unit first, boot it into the new volume (tmsh reboot volume HD1.2), verify, then fail over and repeat on the former active.",
                "Check that the configuration loaded without errors after the boot."],
        "post": ["tmsh show sys version", "tmsh list sys software status", "tmsh show sys failover", "tmsh show cm sync-status", "tmsh show ltm pool", "tmsh show ltm virtual"],
        "rollback": ["tmsh reboot volume HD1.<previous>   (boot the volume that still holds the previous version)", "If needed: tmsh load sys ucs /var/local/ucs/pre-upgrade.ucs"],
        "limits": "No automated upgrade. BIG-IP VE trial / lab licenses limit ISO access and throughput; upgrades need a valid service check date."},
    "fortigate": {
        "pre": ["get system status", "diagnose sys flash list   (active / backup partitions)", "get system ha status", "execute backup config ftp <file> <server> <user> <pass>",
                "diagnose vpn tunnel list", "get router info bgp summary", "get router info ospf neighbor", "diagnose debug config-error-log read"],
        "seq": ["Back up the configuration.", "Check the Fortinet upgrade path tool for intermediate firmware versions; apply each hop in order.",
                "Pick the mode that matches the device:",
                "  (1) FortiManager-managed: upgrade FortiManager first, then push firmware from FortiManager (not directly on the FortiGate).",
                "  (2) Standalone, licensed / online: FortiGuard upgrade, the same mechanism as the built-in upgrade button (GUI System > Firmware & Registration); upgrade through every required intermediate version.",
                "  (3) Offline / air-gapped / unlicensed: download the .out image from the Fortinet support site, upload it manually (GUI File Upload or execute restore image ftp <image> <server> <user> <pass>; MMIT: Image source = Upload), let the unit reboot, then check recovery.",
                "HA: uninterruptible upgrade upgrades the secondary units first, then fails over to a secondary and upgrades the former primary."],
        "post": ["get system status", "get system ha status", "diagnose vpn tunnel list", "get router info bgp summary", "get system interface physical", "diagnose debug config-error-log read"],
        "rollback": ["execute restore image ftp <previous-image> <server> <user> <pass>   (or boot the backup partition)", "Restore the pre-upgrade configuration backup if the downgrade changes the config."],
        "limits": "MMIT can run the standalone FortiGuard or uploaded-image upgrade through the FortiOS REST API; FortiManager-managed units are upgraded from FortiManager. FortiGuard downloads need a FortiCare support contract; unlicensed or air-gapped units (and FortiGate-VM evaluation licenses) need a manual .out upload."},
    "junos": {
        "pre": ["show version", "show system storage", "show chassis alarms", "show chassis cluster status   (SRX clusters: primary / secondary nodes)", "show chassis routing-engine",
                "request system snapshot", "show bgp summary", "show ospf neighbor", "show security ipsec security-associations", "show configuration | save /var/tmp/pre-upgrade.conf"],
        "seq": ["Copy the package to /var/tmp and run request system snapshot to save the current image.", "request system software add /var/tmp/<package> no-copy validate",
                "request system reboot", "Chassis cluster: upgrade the secondary node first; ISSU / NSSU only where the platform and release pair support it.",
                "Dual Routing Engines: upgrade the backup RE first where the release supports it."],
        "post": ["show version", "show chassis alarms", "show chassis cluster status", "show bgp summary", "show ospf neighbor", "show security ipsec security-associations"],
        "rollback": ["request system software rollback", "request system reboot", "Or boot the alternate slice / snapshot saved before the upgrade"],
        "limits": "No automated upgrade. vSRX / vMX / cRPD evaluation images are time-limited; downloads need a Juniper support account."},
    "mikrotik": {
        "pre": ["/system resource print", "/system package print", "/system routerboard print   (current vs upgrade firmware)", "/export file=pre-upgrade",
                "/system backup save name=pre-upgrade", "/interface print", "/routing bgp session print", "/ip ipsec active-peers print", "/interface vrrp print"],
        "seq": ["Export the config and save a binary backup; copy both off the router.", "Set the channel if needed: /system package update set channel=stable",
                "/system package update check-for-updates ; /system package update download", "/system reboot   (installs the downloaded packages)",
                "RouterBOARD firmware: /system routerboard upgrade ; /system reboot   (the second reboot applies the bootloader firmware)", "VRRP pair: upgrade the backup router first."],
        "post": ["/system resource print", "/system package print", "/system routerboard print", "/routing bgp session print", "/ip ipsec active-peers print", "/interface print"],
        "rollback": ["/system package downgrade ; /system reboot   (installs the previous packages kept on the router)", "Or restore the binary backup: /system backup load name=pre-upgrade"],
        "limits": "No automated upgrade. CHR free license is limited to 1 Mbit/s per interface; RouterOS upgrades themselves are free."},
    "pfsense": {
        "pre": ["GUI: Diagnostics > Backup & Restore > Download configuration as XML", "uname -a", "df -h", "beadm list   (ZFS installs: boot environments)",
                "pfctl -ss | wc -l", "GUI: Status > Gateways ; Status > IPsec ; Status > CARP (failover)"],
        "seq": ["Back up config.xml and take a VM snapshot or ZFS boot environment snapshot (beadm create pre-upgrade).",
                "System > Update: select the target branch / version; or console option 13 (Upgrade from console); or run pfSense-upgrade",
                "The upgrade reboots; installed packages are reinstalled afterwards.", "HA (CARP): upgrade the secondary node first, then the primary."],
        "post": ["uname -a", "GUI: Status > Dashboard (version)", "GUI: Status > Gateways", "GUI: Status > IPsec", "GUI: System > Package Manager (packages reinstalled)", "beadm list"],
        "rollback": ["ZFS: beadm activate <previous-boot-environment> ; reboot", "Or restore the VM snapshot / reinstall the previous release and restore config.xml"],
        "limits": "No automated upgrade. pfSense CE upgrades are free; pfSense Plus updates on some appliances need an active subscription."},
    "ubiquiti": {
        "pre": ["UniFi Network application: System Settings > Backups (download a backup)", "EdgeRouter: show version ; show system image ; show configuration commands > /config/pre-upgrade.txt"],
        "seq": ["Upgrade the UniFi Network application (controller) first, then devices one at a time.", "EdgeRouter: add system image <url> ; reboot", "Verify adoption and device status after each reboot."],
        "post": ["UniFi: Devices list shows the target firmware and Connected / Adopted", "EdgeRouter: show version ; show system image"],
        "rollback": ["UniFi: device > Settings > Manage > Custom upgrade with the previous firmware file", "EdgeRouter: set system image default-boot <previous> ; reboot"],
        "limits": "Simulated / runbook only: MMIT never connects to UniFi / Ubiquiti gear to upgrade it; tracking and runbook only."},
    "vyos": {
        "pre": ["show version", "show system image", "show system storage", "show ip bgp summary", "show ip ospf neighbor", "show vpn ipsec sa", "save /config/pre-upgrade.boot"],
        "seq": ["Save the config (above).", "add system image <iso-url or local file>   (the running image stays installed)", "show system image", "reboot   (the new image boots by default)"],
        "post": ["show version", "show system image", "show ip bgp summary", "show ip ospf neighbor", "show vpn ipsec sa"],
        "rollback": ["set system image default-boot <previous-image> ; reboot", "Or pick the previous image in the boot menu; the config is kept per image."],
        "limits": "No automated upgrade. Rolling releases are public; LTS images need a VyOS subscription."},
}
for _k in ("panorama", "panos"):
    VENDOR_DETAIL[_k] = {"pre": [], "seq": [], "post": [],
                         "rollback": ["Reinstall the previous PAN-OS version (request system software install version <previous>), load the configuration saved for that release, and request restart system.",
                                      "Or boot the previous image from the maintenance menu when console access is available."],
                         "limits": VENDOR_EXEC[_k][0] + ". " + VENDOR_EXEC[_k][1]}


def detail_section(vendor):
    """Operator-ready vendor detail appended to the runbook: pre-flight CLI/GUI, vendor sequence, post-flight CLI, rollback, limitations."""
    d = VENDOR_DETAIL.get(vendor)
    if not d: return ""
    L = []
    if vendor not in ("panos", "panorama"):
        L += ["", "Pre-flight CLI / GUI (copy / paste):"] + [f"  > {c}" for c in d["pre"]]
        L += ["", "Upgrade sequence (vendor-specific):"] + [f"  {i}. {c}" for i, c in enumerate(d["seq"], 1)]
        L += ["", "Post-flight verification CLI / GUI:"] + [f"  > {c}" for c in d["post"]]
    L += ["", "Rollback commands:"] + [f"  > {c}" for c in d["rollback"]]
    L += ["", "Vendor limitations:", f"  {d['limits']}"]
    return "\n".join(L)

def checklist(vendor):
    fam = VENDORS.get(vendor, ("", "", "router"))[2]
    return COMMON_PRE + FAMILY_PRE.get(fam, []), COMMON_POST + FAMILY_POST.get(fam, [])


def runbook(plan, asset, manager=None):
    vendor = plan.get("vendor") or ""
    label = VENDORS.get(vendor, (vendor or "Unknown vendor",))[0]
    pre, post = checklist(vendor)
    L = [f"Network-device upgrade runbook - {asset.get('name') or 'device'} ({label})",
         f"Current version: {plan.get('current_version') or 'unknown'} -> target version: {plan.get('target_version') or '?'}",
         f"Plan #{plan.get('id') or '-'} status: {plan.get('status')}" + (f" · change #{plan['change_id']}" if plan.get("change_id") else ""),
         "MMIT does not push firmware or reboot the device on its own: an operator runs these steps inside the approved window" +
         (" (Palo Alto: or presses Execute on the plan page once every gate passes)." if vendor in ("panos", "panorama") else
          " (FortiGate: or runs the read-only REST API pre-flight and gated Execute on the FortiGate upgrade page)." if vendor == "fortigate" else "."), ""]
    if manager: L += [f"Managed by Panorama {manager.get('name')} (PAN-OS {manager.get('os_version') or 'unknown'}): the firewall target must not exceed it.", ""]
    L.append("Pre-flight checks:")
    L += [f"  [ ] {t}" for _k, t in pre]
    L += ["", "Upgrade steps:"]
    L += [f"  {i}. {s}" for i, s in enumerate(VENDOR_STEPS.get(vendor, ["Follow the vendor's upgrade guide for this platform"]), 1)]
    L += ["", "Post-flight checks:"]
    L += [f"  [ ] {t}" for _k, t in post]
    if vendor in ("panos", "panorama"):
        from . import panos_upgrade
        L.append(panos_upgrade.runbook_section(plan, asset, manager))
    L += ["", "Rollback: boot the previous image / partition / snapshot noted above, restore the pre-upgrade config backup from MMIT Config backups,",
          "verify health, then mark the plan Rolled back with notes."]
    det = detail_section(vendor)
    if det: L.append(det)
    return "\n".join(L)


# ---------------------------------------------------------------- data
def baselines(): return q("SELECT * FROM network_patch_baselines ORDER BY vendor, lower(COALESCE(model,'')), id")


def managers_map(): return {r["asset_id"]: r["manager_asset_id"] for r in q("SELECT asset_id, manager_asset_id FROM network_patch_managers")}


def devices(group_id=0, vendor=""):
    """Network assets from the CMDB (tenant-scoped by the DB hook), alphabetical, with vendor, live version and compliance."""
    bl = baselines()
    gm = {}
    for m in q("SELECT m.asset_id, g.id, g.name, g.ring FROM network_patch_group_members m JOIN network_patch_groups g ON g.id=m.group_id ORDER BY lower(g.name)"):
        gm.setdefault(m["asset_id"], []).append({"id": m["id"], "name": m["name"], "ring": m["ring"]})
    out = []
    for a in q("SELECT id, name, type, vendor, model, os_version, ip, site, org_id FROM assets ORDER BY lower(name)"):
        if not is_network(a): continue
        a["vkey"] = detect_vendor(a) or ""
        a["vendor_label"] = VENDORS[a["vkey"]][0] if a["vkey"] else (a.get("vendor") or "Unknown")
        a["current"] = extract_version(a.get("os_version"))
        b = pick_baseline(a["vkey"], a.get("model"), bl) if a["vkey"] else None
        a["baseline"] = b; a["target"] = b["target_version"] if b else ""
        a["compliance"] = compliance(a["current"], b)
        a["groups"] = gm.get(a["id"], [])
        if group_id and not any(g["id"] == group_id for g in a["groups"]): continue
        if vendor and a["vkey"] != vendor: continue
        out.append(a)
    return out


def stats(rows):
    c = {k: 0 for k in COMPLIANCE}
    for r in rows: c[r["compliance"]] += 1
    with_bl = len(rows) - c["No Baseline"]
    return {"devices": len(rows), "by": c, "pct": round(100 * c["Compliant"] / with_bl) if with_bl else None}


def manager_for(asset, mm=None):
    """Panorama managing a Palo Alto firewall: the saved override first, else the only Panorama asset in the same organization."""
    mm = managers_map() if mm is None else mm
    if asset.get("id") in mm:
        return q("SELECT id, name, vendor, model, os_version, org_id FROM assets WHERE id=?", (mm[asset["id"]],), one=True)
    pans = [p for p in q("SELECT id, name, type, vendor, model, os_version, org_id FROM assets WHERE id<>?", (asset.get("id") or 0,)) if detect_vendor(p) == "panorama"
            and p.get("org_id") == asset.get("org_id")]
    return pans[0] if len(pans) == 1 else None


def guardrail(asset, target, mm=None):
    """-> (ok, reason). Panorama must run an equal or higher PAN-OS version than every firewall it manages."""
    v = detect_vendor(asset)
    if not target or ver_key(target) is None: return False, "Target version is missing or unreadable"
    if v == "panos":
        p = manager_for(asset, mm)
        if p:
            pv = extract_version(p.get("os_version"))
            if not pv: return False, f"Managing Panorama {p['name']} has no known PAN-OS version in the CMDB; record it before planning this firewall"
            if ver_cmp(target, pv) == 1:
                return False, f"Blocked: target {target} is above managing Panorama {p['name']} ({pv}). Upgrade Panorama first; it must run an equal or higher PAN-OS version"
    if v == "panorama":
        lower = [d for d in q("SELECT id, name, type, vendor, model, os_version, org_id FROM assets") if detect_vendor(d) == "panos"
                 and (manager_for(d, mm) or {}).get("id") == asset.get("id") and ver_cmp(target, extract_version(d.get("os_version"))) == -1]
        if lower: return False, f"Blocked: target {target} is below managed firewall(s) {', '.join(d['name'] for d in lower)}; Panorama must stay equal or higher"
    return True, ""


def _log(pid, who, action):
    ex("INSERT INTO network_patch_audit(plan_id, ts, who, action) VALUES(?,?,?,?)", (pid, now(), who, action[:500]))


def _asset(u, aid, write=False):
    a = q("SELECT * FROM assets WHERE id=?", (aid,), one=True)
    ten.object_or_404(a)
    if write and not u.get("is_platform_admin"): ten.require_org_access(u, a.get("org_id"), write=True)
    return a


def _row(table, rid, u, write=False):
    r = q(f"SELECT * FROM {table} WHERE id=?", (rid,), one=True)
    ten.object_or_404(r)
    if write and not u.get("is_platform_admin"): ten.owned_write(u, r.get("org_id"))
    return r


def create_plan(u, aid, target="", group_id=None, change_id=None):
    a = _asset(u, aid, write=True)
    vk = detect_vendor(a) or ""
    cur = extract_version(a.get("os_version"))
    if not target:
        b = pick_baseline(vk, a.get("model"), baselines()) if vk else None
        target = b["target_version"] if b else ""
    okg, why = guardrail(a, target)
    st = "planned" if okg else "blocked"
    pid = ex("INSERT INTO network_patch_plans(org_id, asset_id, group_id, vendor, current_version, target_version, change_id, status, blocked_reason, created, updated, who) "
             "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", (a.get("org_id"), aid, group_id, vk, cur, _s(target, 60), change_id, st, why, now(), now(), u["username"]))
    _log(pid, u["username"], f"plan created: {cur or 'unknown'} -> {target or '?'} ({st}{': ' + why if why else ''})")
    audit(u, f"network patching: plan #{pid} for {a['name']} {cur or '?'} -> {target or '?'} ({st})")
    return pid, st, why


TRANSITIONS = {"approve": ("planned",), "start": ("approved",), "complete": ("in_progress",), "rollback": ("in_progress", "approved"),
               "block": ("planned", "approved"), "recheck": ("blocked", "planned", "approved")}


def transition(u, p, action, notes="", update_cmdb=False):
    """-> (ok, message). Pure gatekeeping over one plan row; writes status + audit trail."""
    if action not in TRANSITIONS: return False, "Unknown action"
    if p["status"] not in TRANSITIONS[action]: return False, f"Cannot {action} a plan that is {p['status']}"
    a = q("SELECT * FROM assets WHERE id=?", (p["asset_id"],), one=True) or {}
    pre, post = checklist(p.get("vendor"))
    who, t = u["username"], now()
    if action in ("approve", "recheck", "start"):
        okg, why = guardrail(a, p["target_version"])
        if not okg:
            ex("UPDATE network_patch_plans SET status='blocked', blocked_reason=?, updated=? WHERE id=?", (why, t, p["id"]))
            _log(p["id"], who, f"{action} refused by guardrail: {why}"); return False, why
    if action == "recheck":
        ex("UPDATE network_patch_plans SET status=?, blocked_reason='', current_version=?, updated=? WHERE id=?",
           ("planned" if p["status"] == "blocked" else p["status"], extract_version(a.get("os_version")), t, p["id"]))
        _log(p["id"], who, "guardrail re-checked: OK"); return True, "Guardrail passed"
    if action == "approve":
        if p.get("change_id"):
            ch = q("SELECT status FROM changes WHERE id=?", (p["change_id"],), one=True)
            if not ch: return False, f"Linked change #{p['change_id']} not found"
            if ch["status"] not in ("Approved", "Scheduled", "Implementing", "In Progress"):
                return False, f"Linked change #{p['change_id']} is {ch['status']}; it must be approved first"
        ex("UPDATE network_patch_plans SET status='approved', approved_by=?, approved_at=?, updated=? WHERE id=?", (who, t, t, p["id"]))
    elif action == "start":
        done = json.loads(p.get("preflight_json") or "{}")
        miss = [txt for k, txt in pre if not done.get(k)]
        if miss: return False, f"{len(miss)} pre-flight check(s) not ticked: " + "; ".join(m.split(" (")[0] for m in miss[:3])
        ex("UPDATE network_patch_plans SET status='in_progress', started_at=?, updated=? WHERE id=?", (t, t, p["id"]))
    elif action == "complete":
        done = json.loads(p.get("postflight_json") or "{}")
        miss = [txt for k, txt in post if not done.get(k)]
        if miss: return False, f"{len(miss)} post-flight check(s) not ticked: " + "; ".join(m.split(" (")[0] for m in miss[:3])
        ex("UPDATE network_patch_plans SET status='completed', finished_at=?, updated=?, notes=? WHERE id=?", (t, t, _s(notes, 2000) or p.get("notes") or "", p["id"]))
        if update_cmdb and a:
            ex("UPDATE assets SET os_version=? WHERE id=?", (_update_os_string(a.get("os_version"), p["target_version"]), a["id"]))
    elif action == "rollback":
        if not notes.strip(): return False, "Rollback notes are required (what was rolled back and why)"
        ex("UPDATE network_patch_plans SET status='rolled_back', rollback_notes=?, finished_at=?, updated=? WHERE id=?", (_s(notes, 4000), t, t, p["id"]))
    elif action == "block":
        ex("UPDATE network_patch_plans SET status='blocked', blocked_reason=?, updated=? WHERE id=?", (_s(notes, 500) or "Blocked by operator", t, p["id"]))
    _log(p["id"], who, f"{action}{': ' + notes.strip()[:300] if notes.strip() else ''}")
    audit(u, f"network patching: plan #{p['id']} {action}")
    return True, f"Plan #{p['id']}: {action} done"


def _update_os_string(old, target):
    cur = extract_version(old)
    return (str(old).replace(cur, target, 1) if cur else (f"{old} {target}".strip() if old else target))[:80]


def report_rows(by="device", group_id=0):
    rows = devices(group_id)
    if by == "device":
        return [{"device": r["name"], "ip": r.get("ip") or "", "vendor": r["vendor_label"], "model": r.get("model") or "", "current": r["current"],
                 "target": r["target"], "minimum": (r["baseline"] or {}).get("min_version") or "", "compliance": r["compliance"],
                 "groups": "; ".join(g["name"] for g in r["groups"])} for r in rows]
    keyf = {"vendor": lambda r: [r["vendor_label"]], "group": lambda r: [g["name"] for g in r["groups"]] or ["(no group)"]}[by]
    agg = {}
    for r in rows:
        for k in keyf(r):
            e = agg.setdefault(k, {by: k, "devices": 0, **{c: 0 for c in COMPLIANCE}})
            e["devices"] += 1; e[r["compliance"]] += 1
    return [agg[k] for k in sorted(agg, key=str.lower)]


# ---------------------------------------------------------------- pages
def _can(u, groups): return bool(u.get("is_platform_admin") or u.get("is_admin") or set(groups) & set(u.get("group_list") or []))


TABS = ("overview", "baselines", "groups", "plans", "reports")


@router.get("/netpatch", response_class=HTMLResponse)
def page(request: Request, tab: str = "overview", group: int = 0, vendor: str = "", msg: str = "", edit: int = 0, u=Depends(user)):
    require(u, *VIEW)
    tab = tab if tab in TABS else "overview"
    rows = devices(group, vendor if vendor in VENDORS else "")
    allrows = devices() if (group or vendor) else rows
    groups = q("SELECT * FROM network_patch_groups ORDER BY lower(name)")
    for g in groups:
        g["members"] = [r for r in allrows if any(x["id"] == g["id"] for x in r["groups"])]
        g["stats"] = stats(g["members"]); g["ring_ix"] = RINGS.index(g["ring"]) if g["ring"] in RINGS else 99
    groups.sort(key=lambda g: (g["ring_ix"], g["name"].lower()))
    plans = q("SELECT p.*, a.name aname FROM network_patch_plans p LEFT JOIN assets a ON a.id=p.asset_id ORDER BY p.id DESC LIMIT 200")
    eg = next((g for g in groups if g["id"] == edit), None) if tab == "groups" and edit else None
    eb = q("SELECT * FROM network_patch_baselines WHERE id=?", (edit,), one=True) if tab == "baselines" and edit else None
    mm = managers_map()
    pans = [r for r in allrows if r["vkey"] == "panorama"]
    fws = [dict(r, manager=manager_for(r, mm)) for r in allrows if r["vkey"] == "panos"]
    return render(request, "netpatch.html", u, tab=tab, tabs=TABS, rows=rows, stats=stats(rows), pgroups=groups, plans=plans, baselines=baselines(),
                  vendors=[(k, VENDORS[k][0]) for k in VENDOR_ORDER], rings=RINGS, compliance_states=COMPLIANCE, fgroup=group, fvendor=vendor, msg=msg,
                  can_write=_can(u, WRITE), can_baseline=_can(u, BASELINE_WRITE), orgs=ten.writable_orgs(u), edit_group=eg, edit_baseline=eb,
                  all_devices=allrows, panoramas=pans, firewalls=fws, by_vendor=report_rows("vendor"), by_group=report_rows("group"),
                  vendor_exec=[(VENDORS[k][0], *VENDOR_EXEC[k]) for k in VENDOR_ORDER])


@router.post("/netpatch/baselines/save")
async def baseline_save(request: Request, u=Depends(user)):
    require(u, *BASELINE_WRITE)
    f = await request.form(); bid = int(f.get("id") or 0)
    vendor = f.get("vendor") if f.get("vendor") in VENDORS else ""
    target = _s(f.get("target_version"), 60)
    if not vendor or not target or ver_key(target) is None: return go("/netpatch?tab=baselines", "Vendor and a readable target version are required")
    mn = _s(f.get("min_version"), 60)
    if mn and ver_cmp(mn, target) == 1: return go("/netpatch?tab=baselines", "Minimum supported version cannot be above the target version")
    vals = dict(vendor=vendor, model=_s(f.get("model"), 80), target_version=target, min_version=mn, advisory=_s(f.get("advisory"), 2000), updated_at=now(), who=u["username"])
    if bid:
        _row("network_patch_baselines", bid, u, write=True)
        ex(f"UPDATE network_patch_baselines SET {', '.join(k + '=?' for k in vals)} WHERE id=?", tuple(list(vals.values()) + [bid]))
    else:
        bid = ex(f"INSERT INTO network_patch_baselines({', '.join(vals)}, org_id) VALUES({','.join('?' * (len(vals) + 1))})",
                 tuple(list(vals.values()) + [ten.target_org(u, f.get("org_id") or "")]))
    audit(u, f"network patching: baseline #{bid} {VENDORS[vendor][0]} {vals['model'] or 'all models'} -> {target} saved")
    return go("/netpatch?tab=baselines", f"Baseline saved: {VENDORS[vendor][0]} {target}")


@router.post("/netpatch/baselines/{bid}/delete")
def baseline_delete(bid: int, u=Depends(user)):
    require(u, *BASELINE_WRITE); b = _row("network_patch_baselines", bid, u, write=True)
    ex("DELETE FROM network_patch_baselines WHERE id=?", (bid,)); audit(u, f"network patching: baseline #{bid} deleted")
    return go("/netpatch?tab=baselines", f"Baseline {VENDORS.get(b['vendor'], (b['vendor'],))[0]} {b['target_version']} deleted")


@router.post("/netpatch/groups/save")
async def group_save(request: Request, u=Depends(user)):
    require(u, *WRITE)
    f = await request.form(); gid = int(f.get("id") or 0); name = _s(f.get("name"), 80)
    if not name: return go("/netpatch?tab=groups", "Group name is required")
    vals = dict(name=name, description=_s(f.get("description"), 500), ring=f.get("ring") if f.get("ring") in RINGS else "Lab",
                maint_window=_s(f.get("maint_window"), 120), updated=now(), who=u["username"])
    if gid:
        _row("network_patch_groups", gid, u, write=True)
        ex(f"UPDATE network_patch_groups SET {', '.join(k + '=?' for k in vals)} WHERE id=?", tuple(list(vals.values()) + [gid]))
    else:
        gid = ex(f"INSERT INTO network_patch_groups({', '.join(vals)}, org_id, created) VALUES({','.join('?' * (len(vals) + 2))})",
                 tuple(list(vals.values()) + [ten.target_org(u, f.get("org_id") or ""), now()]))
    ok_ids = {r["id"] for r in devices()}
    ids = [int(x) for x in f.getlist("assets") if str(x).isdigit() and int(x) in ok_ids]
    ex("DELETE FROM network_patch_group_members WHERE group_id=?", (gid,))
    for a in ids: ex("INSERT OR IGNORE INTO network_patch_group_members(group_id, asset_id) VALUES(?,?)", (gid, a))
    audit(u, f"network patching: group #{gid} '{name}' saved ({len(ids)} devices, ring {vals['ring']})")
    return go("/netpatch?tab=groups", f"Patch group '{name}' saved ({len(ids)} devices)")


@router.post("/netpatch/groups/{gid}/delete")
def group_delete(gid: int, u=Depends(user)):
    require(u, *WRITE); g = _row("network_patch_groups", gid, u, write=True)
    ex("DELETE FROM network_patch_group_members WHERE group_id=?", (gid,)); ex("DELETE FROM network_patch_groups WHERE id=?", (gid,))
    audit(u, f"network patching: group #{gid} '{g['name']}' deleted"); return go("/netpatch?tab=groups", f"Patch group '{g['name']}' deleted")


@router.post("/netpatch/groups/{gid}/plan")
def group_plan(gid: int, u=Depends(user)):
    """Plans for every member that is behind its baseline (Panorama members first so firewalls are checked against the right order)."""
    require(u, *WRITE); g = _row("network_patch_groups", gid, u, write=True)
    mem = [r for r in devices(gid) if r["compliance"] in ("Behind Baseline", "Update Available")]
    mem.sort(key=lambda r: (r["vkey"] != "panorama", r["name"].lower()))
    open_ = {r["asset_id"] for r in q("SELECT asset_id FROM network_patch_plans WHERE status IN ('planned','approved','in_progress','blocked')")}
    made = [create_plan(u, r["id"], r["target"], gid) for r in mem if r["id"] not in open_]
    blocked = sum(1 for _p, st, _w in made if st == "blocked")
    return go("/netpatch?tab=plans", f"Group '{g['name']}': {len(made)} plan(s) created, {blocked} blocked by guardrails")


@router.post("/netpatch/managers/save")
def manager_save(u=Depends(user), asset_id: int = Form(...), manager_asset_id: int = Form(0)):
    require(u, *WRITE); a = _asset(u, asset_id, write=True)
    if manager_asset_id:
        m = _asset(u, manager_asset_id)
        if detect_vendor(m) != "panorama": return go("/netpatch?tab=baselines", f"{m['name']} is not a Panorama")
        ex("INSERT INTO network_patch_managers(asset_id, manager_asset_id, who, ts) VALUES(?,?,?,?) ON CONFLICT(asset_id) DO UPDATE SET manager_asset_id=excluded.manager_asset_id, who=excluded.who, ts=excluded.ts",
           (asset_id, manager_asset_id, u["username"], now()))
    else: ex("DELETE FROM network_patch_managers WHERE asset_id=?", (asset_id,))
    audit(u, f"network patching: managing Panorama for {a['name']} set to {manager_asset_id or 'auto'}")
    return go("/netpatch?tab=baselines", f"Managing Panorama for {a['name']} saved")


@router.post("/netpatch/plans/new")
def plan_new(u=Depends(user), asset_id: int = Form(...), target_version: str = Form(""), change_id: int = Form(0)):
    require(u, *WRITE)
    pid, st, why = create_plan(u, asset_id, _s(target_version, 60), None, change_id or None)
    return go(f"/netpatch/plans/{pid}", f"Plan #{pid} created" + (f" but BLOCKED: {why}" if st == "blocked" else ""))


def _plan(u, pid, write=False): return _row("network_patch_plans", pid, u, write)


@router.get("/netpatch/plans/{pid}", response_class=HTMLResponse)
def plan_page(request: Request, pid: int, msg: str = "", u=Depends(user)):
    require(u, *VIEW)
    p = _plan(u, pid); a = q("SELECT * FROM assets WHERE id=?", (p["asset_id"],), one=True) or {"name": "(deleted asset)"}
    pre, post = checklist(p.get("vendor"))
    from . import panos_upgrade
    px = panos_upgrade.view_ctx(p, a) if p.get("asset_id") and a.get("id") else None
    bk = q("SELECT id, ts FROM cfg_versions WHERE asset_id=? ORDER BY id DESC LIMIT 1", (p["asset_id"],), one=True) if _has_table("cfg_versions") else None
    return render(request, "netpatch_plan.html", u, p=p, a=a, pre=pre, post=post, pre_done=json.loads(p["preflight_json"] or "{}"),
                  post_done=json.loads(p["postflight_json"] or "{}"), log=q("SELECT * FROM network_patch_audit WHERE plan_id=? ORDER BY id", (pid,)),
                  runbook=runbook(p, a, manager_for(a) if p.get("vendor") == "panos" else None), last_backup=bk,
                  vendor_label=VENDORS.get(p.get("vendor") or "", (p.get("vendor") or "Unknown",))[0], msg=msg, can_write=_can(u, WRITE), px=px)


def _has_table(t): return bool(q("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (t,), one=True))


@router.post("/netpatch/plans/{pid}/checks")
async def plan_checks(request: Request, pid: int, u=Depends(user)):
    require(u, *WRITE); p = _plan(u, pid, write=True)
    if p["status"] in ("completed", "rolled_back"): return go(f"/netpatch/plans/{pid}", "Plan is closed")
    f = await request.form(); pre, post = checklist(p.get("vendor"))
    pd = {k: True for k, _t in pre if f.get("pre_" + k) == "1"}; od = {k: True for k, _t in post if f.get("post_" + k) == "1"}
    ex("UPDATE network_patch_plans SET preflight_json=?, postflight_json=?, updated=? WHERE id=?", (json.dumps(pd), json.dumps(od), now(), pid))
    _log(pid, u["username"], f"checks saved: pre-flight {len(pd)}/{len(pre)}, post-flight {len(od)}/{len(post)}")
    return go(f"/netpatch/plans/{pid}", f"Checks saved (pre-flight {len(pd)}/{len(pre)}, post-flight {len(od)}/{len(post)})")


@router.post("/netpatch/plans/{pid}/transition")
def plan_transition(pid: int, u=Depends(user), action: str = Form(...), notes: str = Form(""), update_cmdb: str = Form("")):
    require(u, *WRITE); p = _plan(u, pid, write=True)
    _ok, m = transition(u, p, action, notes, update_cmdb == "1")
    return go(f"/netpatch/plans/{pid}", m)


@router.post("/netpatch/plans/{pid}/change")
def plan_change(pid: int, u=Depends(user)):
    require(u, *WRITE); p = _plan(u, pid, write=True)
    a = q("SELECT * FROM assets WHERE id=?", (p["asset_id"],), one=True) or {"name": "?"}
    from ..main import _add_approvals
    label = VENDORS.get(p.get("vendor") or "", (p.get("vendor") or "",))[0]
    cid = ex("INSERT INTO changes(title,description,change_type,risk,requester,status,backout,org_id) VALUES(?,?,?,?,?,?,?,?)",
             (f"Network device upgrade: {a['name']} {p['current_version'] or '?'} -> {p['target_version']}", runbook(p, a, manager_for(a) if p.get("vendor") == "panos" else None),
              "Normal", "High" if label.startswith("Palo Alto") or VENDORS.get(p.get("vendor") or "", ("", "", ""))[2] in ("firewall", "manager") else "Medium",
              u["username"], "Draft", "Boot the previous image / partition / snapshot and restore the pre-upgrade config backup from MMIT Config backups.", p.get("org_id")))
    ex("INSERT OR IGNORE INTO change_items(change_id,kind,ref_id,label) VALUES(?,?,?,?)", (cid, "asset", p["asset_id"], a["name"]))
    _add_approvals(cid, "Network")
    ex("UPDATE network_patch_plans SET change_id=?, updated=? WHERE id=?", (cid, now(), pid))
    _log(pid, u["username"], f"change #{cid} drafted and linked"); audit(u, f"network patching: change #{cid} drafted for plan #{pid}")
    return go(f"/changes/{cid}", f"Change #{cid} drafted for plan #{pid}")


@router.get("/netpatch/plans/{pid}/runbook.txt", response_class=PlainTextResponse)
def plan_runbook(pid: int, u=Depends(user)):
    require(u, *VIEW); p = _plan(u, pid); a = q("SELECT * FROM assets WHERE id=?", (p["asset_id"],), one=True) or {}
    return PlainTextResponse(runbook(p, a, manager_for(a) if p.get("vendor") == "panos" else None),
                             headers={"Content-Disposition": f"attachment; filename=netpatch-plan-{pid}-runbook.txt", "Cache-Control": "no-store"})


@router.get("/netpatch/report.csv")
def report_csv(by: str = "device", group: int = 0, u=Depends(user)):
    require(u, *VIEW); by = by if by in ("device", "group", "vendor") else "device"
    rows = report_rows(by, group)
    b = io.StringIO()
    cols = ["device", "ip", "vendor", "model", "current", "target", "minimum", "compliance", "groups"] if by == "device" else [by, "devices", *COMPLIANCE]
    w = csv.DictWriter(b, fieldnames=cols, extrasaction="ignore"); w.writerow({c: c.replace("_", " ").title() if c in ("device", "ip", "vendor", "model", "current", "target", "minimum", "compliance", "groups", "group", "devices") else c for c in cols})
    for r in rows: w.writerow(r)
    audit(u, f"network patching report CSV ({by}, {len(rows)} rows)")
    return Response(b.getvalue(), media_type="text/csv; charset=utf-8", headers={"Content-Disposition": f"attachment; filename=network-patching-{by}.csv", "Cache-Control": "no-store"})


@router.get("/netpatch/report.json")
def report_json(group: int = 0, u=Depends(user)):
    require(u, *VIEW)
    rows = devices(group)
    body = {"generated": now(), "summary": stats(rows), "devices": report_rows("device", group), "by_group": report_rows("group", group),
            "by_vendor": report_rows("vendor", group)}
    audit(u, f"network patching report JSON ({len(rows)} devices)")
    return Response(json.dumps(body, indent=1), media_type="application/json", headers={"Content-Disposition": "attachment; filename=network-patching.json", "Cache-Control": "no-store"})


# ---------------------------------------------------------------- org-scoped snapshot for reports / evidence packages
ACTIVE_PLANS = ("planned", "approved", "in_progress")
STATUS_ORDER = tuple(sorted(COMPLIANCE))
COMPLIANCE_COLS = ("device", "vendor", "model", "current_version", "target_baseline", "status", "managing_panorama")
PLAN_COLS = ("plan_id", "device", "vendor", "current_version", "target_version", "status", "guardrail_status", "linked_change", "created", "completed")


def _has(t): return bool(ten.q_raw("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (t,)))


def org_snapshot(org_id):
    """Network-device patching compliance + upgrade plans for exactly one organization (org_id match, never subtree or other orgs).

    Reads with q_raw and filters org_id explicitly, so a platform admin (unscoped) and a tenant session get the same per-customer view.
    Reuses the /netpatch helpers (detection, baselines, compliance, guardrail) under that organization's scope. Missing tables or an
    organization without baselines / devices / plans give empty, zero-filled results instead of an error. No credentials are read."""
    oid = int(org_id)
    out = {"org_id": oid, "devices": [], "plans": [], "summary": {"devices": 0, "by": {k: 0 for k in STATUS_ORDER}, "pct": None,
           "baselines": 0, "plans_total": 0, "plans_active": 0, "plans_blocked": 0, "guardrail_blocks": 0,
           "plans_by_status": {s: 0 for s in STATUSES}}, "by_vendor": []}
    try:
        if not _has("assets"): return out
        cols = {c["name"] for c in ten.q_raw("PRAGMA table_info(assets)")}
        demo = " AND COALESCE(demo,0)=0" if "demo" in cols else ""
        assets = ten.q_raw("SELECT id, name, type, vendor, model, os_version, ip, site, org_id FROM assets WHERE org_id=?" + demo + " ORDER BY lower(name)", (oid,))
        bl = ten.q_raw("SELECT * FROM network_patch_baselines WHERE org_id=? ORDER BY vendor, lower(COALESCE(model,'')), id", (oid,)) if _has("network_patch_baselines") else []
        mm = {}
        if _has("network_patch_managers"):
            mm = {r["asset_id"]: r["manager_asset_id"] for r in ten.q_raw(
                "SELECT m.asset_id, m.manager_asset_id FROM network_patch_managers m JOIN assets a ON a.id=m.asset_id WHERE a.org_id=?", (oid,))}
        plans = ten.q_raw("SELECT * FROM network_patch_plans WHERE org_id=? ORDER BY id", (oid,)) if _has("network_patch_plans") else []
        names = {a["id"]: a["name"] for a in ten.q_raw("SELECT id, name FROM assets WHERE org_id=?", (oid,))}
        devs = []
        with ten.as_org_scope(oid):
            for a in assets:
                if not is_network(a): continue
                vk = detect_vendor(a) or ""
                cur = extract_version(a.get("os_version"))
                b = pick_baseline(vk, a.get("model"), bl) if vk else None
                mgr = manager_for(a, mm) if vk == "panos" else None
                if mgr and mgr.get("org_id") != oid: mgr = None
                devs.append({"id": a["id"], "device": a["name"], "vendor": VENDORS[vk][0] if vk else (a.get("vendor") or "Unknown"),
                             "model": a.get("model") or "", "current_version": cur, "target_baseline": b["target_version"] if b else "",
                             "status": compliance(cur, b), "managing_panorama": (mgr or {}).get("name") or ""})
            by_id = {a["id"]: a for a in assets}
            prow = []
            for p in plans:
                a = by_id.get(p["asset_id"])
                if a is None:
                    alt = ten.q_raw("SELECT * FROM assets WHERE id=? AND org_id=?", (p["asset_id"], oid))   # demo devices
                    a = alt[0] if alt else {}
                okg, why = guardrail(a, p.get("target_version"), mm) if a else (False, "Device no longer in this customer's CMDB")
                vk = p.get("vendor") or ""
                prow.append({"plan_id": p["id"], "device": names.get(p["asset_id"]) or "(deleted device)",
                             "vendor": VENDORS[vk][0] if vk in VENDORS else (vk or "Unknown"),
                             "current_version": p.get("current_version") or "", "target_version": p.get("target_version") or "",
                             "status": p.get("status") or "", "guardrail_status": "OK" if okg else (why or "Blocked"),
                             "linked_change": p.get("change_id") or "", "created": p.get("created") or "",
                             "completed": p.get("finished_at") or "" if p.get("status") in ("completed", "rolled_back") else ""})
    except Exception:
        return out
    s = out["summary"]; s["baselines"] = len(bl); s["devices"] = len(devs)
    for d in devs: s["by"][d["status"]] = s["by"].get(d["status"], 0) + 1
    with_bl = len(devs) - s["by"].get("No Baseline", 0)
    s["pct"] = round(100 * s["by"].get("Compliant", 0) / with_bl) if with_bl else None
    s["plans_total"] = len(prow)
    s["plans_active"] = sum(1 for p in prow if p["status"] in ACTIVE_PLANS)
    s["plans_blocked"] = sum(1 for p in prow if p["status"] == "blocked")
    s["guardrail_blocks"] = sum(1 for p, r in zip(prow, plans) if p["status"] == "blocked" and "Panorama" in ((r.get("blocked_reason") or "") + " " + (p["guardrail_status"] or "")))
    for p in prow:
        if p["status"] in s["plans_by_status"]: s["plans_by_status"][p["status"]] += 1
    agg = {}
    for d in devs:
        e = agg.setdefault(d["vendor"], {"vendor": d["vendor"], "devices": 0, **{c: 0 for c in STATUS_ORDER}})
        e["devices"] += 1; e[d["status"]] += 1
    out["devices"] = devs; out["plans"] = prow
    out["by_vendor"] = [agg[k] for k in sorted(agg, key=str.lower)]
    return out
