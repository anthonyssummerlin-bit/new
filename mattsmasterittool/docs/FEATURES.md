# Features

Operator help skeleton: [docs/help/](help/README.md).

MMIT — Matt's Master IT Tool

A single-server IT operations tool built on FastAPI, SQLite and Jinja. It covers tickets, changes, CMDB, monitoring, CVEs, compliance, certificates, cloud/FinOps, finance, projects, switch ports, Ansible, circuits and vendors.
Every status uses the same colors: 🟢 green = fine · 🟡 yellow = look soon · 🔴 red = act now · ⚪ grey = unknown / not checked. Click any tile to drill in.

## Deploy (Ubuntu 24.04, e.g. 192.0.2.200)
Two options: the server install below ([install/server/INSTALL.md](../install/server/INSTALL.md)) or the Docker compose install ([install/container/README.md](../install/container/README.md)).
```bash
scp mmit.zip user@192.0.2.200:~ && ssh user@192.0.2.200
sudo apt-get install -y unzip && unzip -o mmit.zip && cd mmit
sudo bash install/server/install.sh     # install/install.sh and deploy/install.sh are shims to this
sudo cat /opt/mmit/data/initial_admin_password.txt   # first login: admin
```
`install.sh` also installs the scan engine (nmap, ansible-core, OpenSCAP, SCAP Security Guide, sshpass, pywinrm), puts a raw-socket-capable copy of nmap at `/opt/mmit/bin/nmap` (setcap, mmit group only, service capability bounding set limited to raw sockets), and loads compliance content: SSG datastreams, NIST 800-53r5 + LOW/MODERATE/HIGH + 800-171r3 OSCAL, and the DISA CCI list. Air-gapped: put `scap-security-guide-*.zip`, `U_SRG-STIG_Library_*.zip` and the NIST OSCAL JSON files in `mmit/content/` before running it; otherwise the distro SSG is used. Add the full DISA STIG library with `sudo MMIT_FETCH_STIG=1 bash install/server/install.sh` or from **Compliance → Library**. Re-fetch any time: `sudo -u mmit env ITOPS_DB=/opt/mmit/data/itops.db /opt/mmit/.venv/bin/python -m app.content_cli ssg nist stig`.

`install.sh` is idempotent, so re-run it to upgrade. It migrates an older `/opt/itops` install to `/opt/mmit` and installs the systemd unit `mmit.service` and the nginx TLS front end (self-signed until you replace it). After first login, set Settings → Base URL to `https://192.0.2.200` so agent and SNMP commands point at the right place.

## Monitoring model
- **Servers/workstations**: Add Agent wizard → single-use enroll token (hashed and revocable) → `mmit_agent.py --enroll`. The asset is auto-registered in the CMDB.
- First-run setup checklist (`/setup/checklist`, platform admin): progress across create customer, add devices, set up collectors, run backup, review legal/About — links into existing guided flows.
- CMDB Lifecycle / EOL dashboard (`/assets/lifecycle/eol`): tenant-scoped assets by status (supported, nearing end of sale/support, past end of life), CSV export, and an empty state that links into Look up lifecycle (preview → accept). No email.

- **Appliances (firewalls, F5, Gigamon, ExtraHop, switches)**: these **never** get an agent. They are monitored agentlessly through a vendor API with a read-only token, a read-only SSH account, or SNMP (there's a wizard with per-vendor least-privilege setup steps). Credentials are encrypted at rest, and a device is saved only after its test passes.


### Monitoring list view
Monitoring → the main page is a list (it replaced the card grid). Columns: **Hostname** (agent-reported hostname, otherwise the saved asset name; no reverse DNS), **IP address**, **Device type** (saved CMDB type, common names normalized e.g. `firewall`→Firewall, blank → Unknown; never guessed from the IP), **Status** (Up / Warning / Down / Unknown / Stale / Not monitored, colored *and* written; Stale = monitored device whose last good data is >15 min old; **Not monitored** = no agent, SNMP, API or SSH collection is configured, so a saved `up` from a discovery scan or import is *not* shown as Up — the saved inventory status appears underneath and in its own CSV column, the CMDB value is not changed; DEMO rows keep their simulated status and badge), **Collection** (Agent, API, SSH, SNMP, Multiple (…), or Not configured — from saved evidence only; MMIT has no ping-only monitor so Ping is never shown), Last seen.
- Click a column heading to sort (▲/▼, `aria-sort`); IPs sort numerically (IPv4, then IPv6, blanks last); text is case-insensitive; ties break on hostname.
- Search hostname/asset name/IP; filter by type, status, collection; **Clear filters**; row count; 100 rows per page.
- **Export CSV** downloads every matching row (not just the page) in the same order, UTF-8 with BOM, spreadsheet-formula-safe (cells starting `= + - @` get a leading `'`; valid IPs untouched). No credentials, SNMP communities or hashes are queried or exported. Tenant users see only their orgs; global admins see all; read-only users can view and export.
- Add Agent / Add Device / SNMP discovery / vendor library buttons and DEMO badges are unchanged. Each row links to the device page.

## Features (all tested end to end by `tests/e2e_test.py`, 79-page crawl with 0 errors)
- Dashboard tiles for each area and SLA trend charts; per-alert buttons create a ticket or a vendor case.
- CVEs: version-aware matching (CISA KEV is split into *confirmed* vs *possible — verify version*), with a confidence column.
- IPAM: subnets, utilisation, next-free allocation.
- Certificates: tenant-isolated inventory with color expiry (green/yellow/red), expiring-soon dashboard, PEM import, and **read-only TLS discovery on ports already in `asset_ports`** (known TLS ports only — never invents or port-scans). Internal CA / CSR / ACME remain available; inventory path keeps auto-renew and email **off**. Explicit renew opens a change for review. Private-key download is Admin-only and audited.
- Cloud/FinOps: AWS, Azure and GCP (including Gov regions), encrypted credentials, FOCUS CSV import, live Azure retail pricing, savings ideas, demo data.
- Finance: contracts and renewals, budget vs actual by fiscal year, EOL replacement forecast, alerts.
- Projects: WBS, Gantt, time log, RACI, export to MS Project (MSPDI XML) and Excel.
- Scans: Nessus `.nessus`, STIG `.ckl`/`.cklb`/XCCDF import → findings + modern checklist/reviews (Rule_Ver+digest) → POA&M export.
- Switch-port self-service: request → change → generated config → Ansible job.
- Ansible runner: `--check` (dry run) by default; live mode is a Settings toggle. It's flagged when Ansible isn't installed.
- Circuits, vendors and vendor cases. Cases stay **drafts** and are never auto-submitted to a vendor.
- Report Viewer: filters, charts, saved/shared views, scheduled email, print/PDF export.
- Dark mode (per user plus a cookie). PDFs and print always use light mode.

## Phase 3
- **Scans & Findings** (menu: Scans, Findings): policies (discovery, vulnerability, authenticated compliance via OpenSCAP/SSG, STIG), schedules, live job progress, credential vault (encrypted), findings with CVE/KEV/STIG detail, export, POA&M. Three builtin policies are seeded: **Weekly discovery — all known subnets** (Sunday 02:00, enabled) and **Weekly compliance (STIG/CIS/FIPS) + certificates — all assets** (Saturday 03:00, enabled) stay on; **Nightly vulnerability scan — all assets** (daily 01:00) is **off by default**. Turn it on with the existing Enable toggle (or the enabled checkbox on the policy page). `/vulnscan` scheduled scans stay off unless `schedule_hours` is set (default 0). EPSS/KEV catalog refreshes are data updates, not asset scans.
- **Control library** (Compliance → Library / Frameworks): DISA STIG XCCDF (full library zip or single benchmarks), NIST SP 800-53 Rev 5 (Release 5.2.0) with LOW/MODERATE/HIGH baselines and CCI→800-53 mapping, NIST 800-171 Rev3, FIPS 140-3 checks, CIS via SSG profiles or your licensed CIS-CAT/XCCDF upload. Auto-assignment by device type; per-asset checklists with bulk status, comments, evidence; export CKL / CKLB / XLSX; rollups by framework, asset, CAT I, and NIST family.
- **SNMP vendor library** (Monitoring → Library): 52 data-center products (FortiGate, Palo Alto, Cisco ASA/FTD/IOS/NX-OS/ACI, Arista, Juniper, F5, Citrix, Infoblox, ESXi/vCenter, Proxmox, Hyper-V, Nutanix, NetApp, Pure, iDRAC/iLO, APC/Eaton …) with SNMPv3 authPriv configs (SHA-256 / AES preferred), key OIDs, and a live Test button. v2c is not offered.
- **Tickets**: notes timeline (internal vs customer-visible), attachments (25 MB), edit history, linked changes, system notes on status changes.
- **Changes**: affected CMDB items (assets by list/group/site/type/tag/subnet, circuits, applications), criticality, impact summary (owners, sites, counts), conflict detection with other changes, notify owners.
- **Service Store forms**: typed fields (dropdowns from CMDB/IPAM/users/groups/apps, IP/CIDR/port validation, dates), repeatable rows (multiple firewall rules in one request), show-if logic (LB public vs private), app-driven role dropdown for access requests. Selected CMDB assets become the change's affected items. Admins edit forms at **Store → Edit forms** (row editor or JSON, preview, versions/restore, reset to default) and manage Applications/roles there.

## Stubbed / not yet proven against real systems
- SNMPv3 live polling only; real devices. v2c communities are not used for polling or discovery.
- Online download of the full DISA STIG library and the SSG GitHub release on the target server (both verified from the build box; install-time fetch not run on a real Ubuntu host).
- `install/server/install.sh` package/setcap steps have not been run on a clean Ubuntu 24.04 VM.
- Live AWS/GCP/Azure cost sync (code paths exist; only demo data and FOCUS import are tested).
- Live ACME issuance (needs DNS/HTTP reachability).
- Vendor APIs for Gigamon, ExtraHop, FortiGate, F5 and Cisco FTD (FDM REST); read-only SSH for Cisco IOS, Junos, VyOS, MikroTik RouterOS and pfSense. Lab-verified 2026-11-29 against PAN-OS 11.1 (PA-440, PA-VM, Panorama), FortiOS 7.4.9, BIG-IP 17.1, IOS-XE 17.18, FTD 7.4.2, VyOS rolling, RouterOS 7.24 and pfSense 2.9.2. Palo Alto is tested only against a fake TLS device. The Add device form has a **Generate API key** button for Palo Alto: it calls `type=keygen` with a username/password once and fills in the key; the password is not kept.
- Ansible execution (not installed on the build box, so jobs queue only).
- SNMP against real devices, and SMTP delivery of scheduled reports (needs SMTP set in Settings).

## Roadmap
1. Validate the vendor pollers against real PAN-OS, F5, FortiGate, Gigamon and ExtraHop units in the lab.
2. Live cloud cost sync with scheduled pulls, plus budget anomaly alerts.
3. LDAP/AD and SAML/OIDC single sign-on.
4. Postgres option and HA; backup/restore UI.
5. eMASS-ready POA&M export and STIG checklist editing.
6. Mobile layout for on-call; push notifications.

## Dev
```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
ITOPS_DB=/tmp/mmit.db .venv/bin/uvicorn app.main:app --port 8000
export MMIT_PWFILE=/tmp/initial_admin_password.txt
for t in e2e_test e2e_p3 e2e_lib e2e_snmp e2e_tc e2e_forms; do PYTHONPATH=. .venv/bin/python tests/$t.py http://127.0.0.1:8000; done
.venv/bin/python tests/crawl.py http://127.0.0.1:8000 $MMIT_PWFILE
```

## Findings ↔ tickets/changes, ISSO closed-loop remediation, CIS Benchmark upload

**Linked findings.** Tickets and changes have a *Linked findings* panel: severity, asset, title, status, unlink, and a *Link more findings* picker (search or paste IDs). Findings link to many tickets and many changes. *Findings → select → One ticket for selected / Remediation change for selected* links them automatically, and so does *Create ticket* on a finding. When every linked finding is done the ticket suggests resolving. Resolving a ticket can move its open findings to **Pending Verification** until a rescan. Exports: `findings` (tickets/changes columns) and the `finding_links` report.

**ISSO loop.** Scan → finding → ticket (routed by the asset's owner group) → *Open remediation change* on the ticket (findings and affected assets carry over; Ansible fix jobs run check-mode first, the real run only after approval and with Ansible live on) → change *Completed* → a **targeted verification rescan** of only the affected assets and scan types → findings update to Fixed or Still Open (Still Open reopens the ticket) → **ISSO → Pending ISSO verification** queue with before/after evidence → *Verify & close* or *Reject* (comment required). Signing off every linked finding closes the ticket.
If a fix can't be pushed, record **Manual Fix**, **Risk Acceptance** or **POA&M** on the finding with a justification (a milestone is required for the last two). Manual fixes still need a verification rescan or uploaded evidence before the ISSO can sign off.
Every finding, ticket and change shows a lifecycle timeline (Identified → Assigned → Change → Fixed → Verified). `/isso` shows counts at each stage, with aging. *Evidence package* (PDF + zip) per finding or ticket contains the finding and scan output, ticket timeline, change record with approvals, job output, verification scan, uploaded evidence and the ISSO sign-off. `/isso/poam.xlsx` exports unresolved items.

**CIS Benchmark upload.** Library → *Upload CIS Benchmark* accepts PDF, CSV, XLSX or ZIP (with XCCDF xml, CSV, XLSX or PDFs inside). PDFs are parsed with `pdftotext -layout` (poppler-utils; pdfplumber fallback) into number, title, profile (L1/L2/NG/BitLocker), Automated/Manual, description, rationale, impact, audit, remediation, default value, references and CIS Controls. The preview compares the parsed count with the PDF's own *Appendix: Summary Table* before you pick product, version and device type. Re-importing the same product and version dedupes; a new version is kept as a separate checklist. CSV/XLSX get a column-mapping screen. Imported benchmarks are normal checklists: they auto-assign by device type or can be assigned manually. PAN-OS and FortiGate config-audit rules and Windows WinRM checks also auto-fill the matching CIS recommendations (`scanner.CIS_RX`).
CLI: `python -m app.content_cli cis FILE [--product P --version V --device-type T] [--dry-run]`.
Check the parser against your own PDFs (it prints counts only): `python tests/cis_validate.py /path/to/pdfs`.
CIS Benchmarks are licensed content. None ships with MMIT, and the repo tests use a synthetic reportlab PDF (`tests/cis_synth.py`).

## Phase 4

### Network config backup & drift (`/netcfg`)
- Schedule a pull per device (Firewall / Switch / Router / Load Balancer assets), running every N hours. Supported pull methods:
  - **API**: PAN-OS XML API, FortiOS `monitor/system/config/backup`, Arista eAPI, F5 iControl REST.
  - **SSH**: Cisco IOS/NX-OS `show running-config`, Arista, Juniper `show configuration | display set`, PAN-OS set format, FortiGate `show full-configuration`, F5 `tmsh list`.
  - **Manual upload.**
- Credentials come from the Credential Vault or the device's Monitoring credentials. Both are stored encrypted.
- Versions are stored only when the config changes. Volatile lines (timestamps, ntp clock-period, prompts) are ignored, and each version is identified by its SHA-256.
- The diff viewer has side-by-side and unified modes.
- Every pull is compared with the **approved baseline**:
  - If the device has no approved or in-progress change, the drift is unapproved. It raises a High `config-drift` alert (webhook / Splunk HEC / email), and one click opens an Emergency change from it.
  - If the device is listed on an approved change, the drift is marked *expected* and linked to that change. The change page shows the captured versions. Approving the version as the new baseline closes the drift and adds a note to the change's ticket.
- Background scheduler setting: `ITOPS_P4_SECONDS` (default 30).

### Firewall rule analyzer (`/fwrules`)
- Inputs: PAN-OS XML or `set` format, FortiGate CLI, CSV, or the device's latest config backup.
- Address objects, address groups and services are resolved, and IP containment uses real subnet math.
- It finds:
  - any-any and overly permissive allow rules
  - shadowed rules (an earlier rule is a superset with the opposite action)
  - redundant rules
  - unused rules (0 hits) and stale rules (no hit in more than 90 days)
  - disabled rules
- Hit counts: a CSV (`name,hits,last_hit`), PAN `rule-hit-count` XML, or a live pull through the PAN or FortiGate API.
- Selected recommendations become a Draft change. It includes vendor CLI, a backout to the config baseline, the device as an item, and Network approvals. Nothing is pushed to the firewall.

### Syslog receiver & log search (`/logs`)
- Listens on UDP and TCP **5514**. Set `ITOPS_SYSLOG_PORT`, or 0 to disable. install.sh opens the port in ufw. To use 514, NAT 514 → 5514 on the network.
- Message formats: RFC3164, RFC5424, and TCP octet-counted or newline framing. Each message is mapped to an asset by source IP or hostname, written in batches, and kept searchable for `syslog_retention_days` (default 183, the OMB M-26-14 six months), then moved to verified gzip day archives kept for `log_archive_days` (default 365). See `/logs/retention`.
- Search: words, `-exclude` and `/regex/`, plus host, severity and time filters. There's a histogram, a top-hosts list and a text export. Each asset page shows its recent logs.
- Alert rules: a regex, an optional host regex and a severity ceiling, with N matches in M minutes. A match fires an alert (webhook / HEC / email) and can open a ticket for a group. Each rule has a cooldown.
- Forwarding (Admin settings on `/logs`): Splunk HEC (`sourcetype=syslog`, with severity/facility/src_ip fields) and/or another syslog host over UDP.

### Knowledge base & runbooks (`/kb`)
- Markdown articles and runbooks with tags, a Draft/Published/Retired status and an owner group.
- Every save creates a version, with diff and restore.
- Markdown rendering is sanitized: HTML is escaped, and only http(s) and relative links are allowed.
- Links to tickets, assets, findings and changes. Each of those pages shows the linked articles, plus keyword-based suggestions with a one-click link.
- Runbooks render `- [ ]` steps as a checklist. **Log run** writes the steps that were done to the ticket as a system note.
- "Draft article from this ticket" captures the description and notes as a draft.

### On-call & paging (`/oncall`)
- Schedules: daily or weekly rotation with a handoff time, plus overrides. A 14-day timeline shows who's on call.
- Escalation policies: up to 3 steps, repeated N times. Each step targets an on-call schedule, a user, or everyone in a group, over email, SMS and/or webhook, with an escalation delay.
- Page lifecycle: Triggered → Acknowledged → Resolved. Acknowledging stops escalation, and every notification is logged.
- Channels:
  - SMTP email, using the existing settings.
  - SMS through any HTTP gateway: JSON `{to,from,message}`, or a Twilio-style form post. The Authorization header is stored encrypted.
  - A personal webhook and a global webhook (Slack/Teams/etc).
- Each notification carries an unguessable `/page/<token>` link that acknowledges or resolves that one page without logging in.
- Inbound API: `POST /api/oncall/trigger` with `X-Page-Token` (`{title,detail,severity,group,dedup}`, or `{action:"ack"|"resolve",dedup}`).
- P1 tickets page the owning group's policy, and resolving the ticket resolves the page.

### Privileged access (PAM) — `/pam`
Builds on the encrypted Credential Vault. Per-credential policy (ISSO/Admin): rotation interval, ticket-required, max check-out minutes, owner group, rotate-after-use.
Check-out is exclusive, needs a reason (and a valid ticket when required), is time-boxed and posts a system note to the ticket. Only the active holder can reveal the
secret (no-store page, audited; SSH private keys: Admin only). Check-in (or forced check-in by ISSO/Admin); overdue check-outs auto-expire with an alert.
Rotation generates or accepts a new secret, shows a generated one once, and keeps the previous value encrypted in history (vault edits too). Rotation-due /
overdue reminders go out daily via the alert channels (`pam-rotation`). Rotation is **not pushed to devices** — set the new value on the device yourself.
Audit trail: `/pam/audit`. Private key download (`/pam/{id}/key`) is Admin-only and audited.

### Backup monitoring — `/backups`
Connectors: Veeam B&R REST v1 (`/api/v1/jobs/states`, OAuth2), Commvault Command Center (`/webconsole/api/Job`), Rubrik CDM (`/api/v1/event/latest`), and
generic JSON (pull a URL, or push to `POST /api/backups/report` with `X-Backup-Token`). Credentials come from the vault. Jobs are matched to assets by name;
a failed job or a missed RPO (default 26 h, per job) fires a `backup-failed` alert and opens one P2 ticket per failure episode; the next success clears it and
notes the ticket. Lab/test hook: `ITOPS_BACKUP_FIXTURE_DIR` reads `{vendor}.json` instead of calling the appliance.

### Customer-facing status page — public `/status`, `/status.json`, `/status/rss`; staff at `/statuspage`
Components grouped on a public page (no login, HTML-escaped, auto-refresh). Incidents (Investigating → Identified → Monitoring → Resolved) and
maintenance windows (Scheduled → In Progress → Completed) set component status by impact. "Publish to status page" on open tickets and
"Announce maintenance" on Approved/Scheduled changes pre-link them; each public update is noted on the ticket. A linked ticket that resolves
auto-resolves its incident (toggle in settings); maintenance follows its change's status. Only text typed into public updates is published.
Expose `/status*` through your reverse proxy only if you want it reachable by customers; it shares the app's host.

### Topology map — `/topology`
CMDB assets store Hardware EOL and OS EOL separately (source/tier/checked-at); Overall EOL is the earliest applicable date. Virtual assets show Hardware EOL as N/A. FortiGate model matching includes FortiGate-61E / FG-61E / FGT61E / 61E.

**Collect now** reads every source MMIT already has (read-only; nothing on any device changes) and says what ran in the result banner (for example `SNMPv3: 0 (no asset has SNMPv3 credentials) · Device API: 4 ok · SSH: 4 ok · Config backups: 11 parsed · IPAM subnets: 2 · Links: 30`); the page header shows how many assets each source can use. Each source is stored separately per asset, so one never overwrites another:

- **SNMPv3** (opt-in credentials on the asset; v2c is never used): LLDP-MIB, Cisco CDP, ARP and bridge MAC tables.
- **Device API** through the asset's saved read-only connection (never the write credential; the CMDB-host and tenant guards of Config backup apply): PAN-OS firewalls (LLDP, ARP, interfaces, routes), FortiGate (LLDP, ARP, interfaces, routes), F5 BIG-IP (ARP, self IPs, routes), Cisco FTD (interfaces, static routes; endpoints a model lacks are skipped).
- **SSH** read-only `show` commands with short timeouts: Cisco IOS-XE (LLDP, CDP, ARP, interfaces, routes), VyOS, MikroTik (neighbors incl. MNDP, ARP, addresses, routes), pfSense (ARP, interfaces, routes, LLDP when installed).
- **Stored configuration backups** (latest per asset, parsed offline, no device contact): interface addresses and static-route next hops. Panorama's own backup is skipped (it holds the managed firewalls' template objects).
- **IPAM subnets** and shared networks inferred from device interface addresses become LAN hub nodes, so managed devices, servers and agents appear on their subnet even when LLDP is off. Demo assets and demo subnets are never drawn.
- **IPsec tunnels**: a tunnel between two managed devices is one link; a tunnel whose far side is a partner MMIT does not manage becomes an external-partner node (customer, gateway, status, traffic selectors; never a key). Draft and Disabled tunnels are not drawn.
- **DCIM cables** and the neighbor API (`POST /api/topology/neighbors`, `X-Topo-Token`; also accepts `ifaces` and `routes`).

Link types: LLDP, CDP, MNDP, ARP/MAC (host on an access port), ARP, shared /30 or /31 (two assets on one point-to-point subnet), route next hop (a static route whose next hop is another asset's address, only when no direct link exists), LAN subnet, DCIM cable, IPsec. Unknown neighbors appear as unmanaged nodes. Collection is never automatic unless "Collect automatically" is ticked (off by default, never at startup).
The map is an interactive SVG using the theme colours (light and dark; drag, zoom, pan, site filter, click-through, hover for source and interface/IP details, layout saved per browser); `/topology.json` exposes the graph.
**View controls** (saved in your browser): the legend pills switch each link type on or off; presets All / Network core only plus Show servers / hosts, Show subnet hubs and Hide isolated nodes; Layout Tiered (Clean) (firewalls and partners, routers / switches / load balancers, subnet hubs, servers / hosts in rows that never overlap) or Force (Spread); Fit to view, Re-layout and Reset layout (clears dragged positions). **Collection sources** next to Collect now switches SNMPv3, Device API, SSH, Config backups, IPAM subnets, DCIM cables and IPsec tunnels on or off (a source that is off is neither collected nor drawn; saved with Collect now or Save only).
**Export** (matches what is visible): JPEG, PNG (2x, filled with the theme background, optional title and legend), SVG (standalone), JSON, Lucidchart CSV (`/topology/export/lucid.csv`) and Visio (`/topology/export.vsdx`, a real .vsdx package: opens in Microsoft Visio and imports into Lucidchart).
Lab/test hooks: `ITOPS_TOPO_FIXTURE_DIR` reads `{asset name}.json` instead of walking the device; `ITOPS_TOPO_DEVICE_FIXTURE_DIR` reads `{asset name}.api.json` / `.ssh.json` instead of calling a device.

### IPsec tunnels — /ipsec (0.30.0)
Two tunnel types. **Managed <-> Managed**: Side A and Side B are CMDB firewalls / routers; MMIT renders matching configs for both sides. **Managed <-> External partner**: Side A is a CMDB device and the partner's organization, contact, vendor/device, peer IP, subnets, status and ticket reference are stored on the tunnel; MMIT renders Side A's config and a Partner Handoff Sheet (Markdown + printable HTML, PSK omitted unless an admin explicitly includes it).
- Route-based or policy-based, IKEv1 / IKEv2, Phase 1 / Phase 2 crypto, DPD, tunnel interface IPs, subnets; statuses Active, Decommissioned, Down, Planning, Waiting on Partner.
- Generators (alphabetical): Cisco FTD, Cisco IOS-XE, FortiGate, Generic / Other (vendor-neutral sheet for untested platforms), MikroTik, Palo Alto PAN-OS, pfSense, VyOS. Copy-only; never pushed.
- PSK: 32-character generator, encrypted at rest, masked by default, admin-only reveal (audited); never in on-screen configs, Change Requests, worksheets or audit entries.
- Create Change Request (both sides + configs, devices linked, Network approval). Check tunnel status: click-only, read-only (PAN-OS, FortiGate, VyOS, MikroTik, pfSense, IOS-XE; FTD reports Unknown).
- Tunnels appear on the Topology map: a managed pair is one IPsec link; a partner tunnel links Side A to an external-partner node.

### Config backup export (/netcfg/exports) (0.33.0)
- Admin-only off-box export of the latest config of every device to FTP / FTPS (explicit TLS default, Plain FTP with a warning), Git (HTTPS token or SSH deploy key) or SFTP (password or key, optional pinned host key).
- Folder tree <base prefix>/<site>/<vendor>/<device>/YYYY/MM/DD/<file> plus latest.<ext>; on Git, the history of latest.cfg is the change log. Path segments are sanitized.
- Unchanged devices are skipped (SHA-256 per destination), so a repeat sync uploads nothing and makes no empty commit.
- Test connection, Sync now, Sync all enabled destinations, run history (exported / unchanged / skipped / errors / duration / commit / redacted errors), audit log.
- Opt-in schedule per destination, OFF by default (every 4 / 6 / 12 / 24 h or daily at a time). It never runs at startup, and missed windows are skipped. Secrets are encrypted, never shown again and redacted from every error.

### Master CMDB Sync (/cmdb/sync) (0.32.0)
- Admin-only **Sync All to CMDB** (on the CMDB and Monitoring pages) plus **Sync Now** on each asset page. Sources, alphabetical: Agents (refresh_inventory job + telemetry), Certificates, Device API, SNMP, SSH, Topology. All device reads are read-only.
- Hand-typed OS / model / serial are kept unless the admin ticks the overwrite box. Scope can be All or Customer / Asset type / Site.
- Shows live progress (updated / queued / unchanged / skipped / errors), which agent jobs have been picked up, run history, and a CSV per run.
- Schedule is opt-in and OFF by default (every N hours, or daily / weekly at a set time). It never runs at startup, and missed windows are skipped.

### Server patching (/patching) and software inventory (/software) (0.31.0)
- Data from the MMIT agent over outbound HTTPS 443: Linux agent 2.2.0 (dpkg / rpm packages, apt-get -s / dnf check-update pending updates, reboot flag) and Windows agent 2.3.0 (registry Uninstall keys 64/32-bit, Windows Update searcher, reboot flags). Inventory is sent on startup, about hourly, or on request.
- Installed software lands in asset_packages (shared with credentialed scans) and shows on the CMDB asset page with a Patch status card. /software: By Software and By Server views, name / server / patch group / OS / publisher filters, CSV export.
- Patch groups with maintenance window, OS scope and reboot policy; automatic schedules off by default. Compliance = 0 pending security updates; Patch Compliance CSV.
- Jobs: Refresh inventory, Dry-run / preview (simulation only) and Queue patch run (typed confirmation; host must opt in with MMIT_ENABLE_PATCHING=1 at agent install). Agents pull jobs on check-in; results and full output are kept in patch history. Create Change Request drafts a change with the pending update list.
- Network-device patching (firewalls, switches, routers) lives in Network patching (/netpatch): vendor baselines, patch groups with rollout rings, approval-gated upgrade plans with pre/post-flight checklists and runbooks, the Panorama-before-firewall guardrail and CSV / JSON reports. Palo Alto PAN-OS and Panorama plans can also be executed over the XML API: hop planner (base `.0` images, multi-release steps, downgrades), read-only dry-run pre-flight, gated upgrade / downgrade (typed confirmation) with live step progress, solo firewalls on their own API and Panorama-managed firewalls only through Panorama (Panorama first); other vendors are runbook + compliance (Ubiquiti simulated).

## DCIM (`/dcim`)
Sites → rooms (cooling kW) → rows → racks (U height, optional kW budget). Rack page: front/rear elevation; drag devices to move them
(`POST /dcim/mounts/{id}/move`, JSON `{u_start, face}`, 409 if the U is taken) or drag a CMDB asset onto a slot to place it. Mount faces:
full depth, front only, rear only. Power: room circuits (V × A × 80 %, × √3 for 3-phase) → rack PDUs on feed A/B with measured watts;
with A+B feeds the rack capacity is the smaller feed. Patch panels have ports 1–N (front) and r1–rN (rear); cable trace follows
front→rear through panels. Device-to-device cables become `cable` links on the topology map; the asset page shows rack, U and far ends.
`/dcim/reports`: space, power and heat (BTU/h) vs room cooling.

## Time / NTP (`/settings/time`, `/health`)
Admin page: primary (default `time.nist.gov`, marked `prefer`), backup (default `time.google.com`) and up to 10 custom servers
(domain controllers, GPS appliance). Saving validates every hostname/IP and writes `data/ntp/desired.conf`. `install.sh` installs
chrony, the root helper `/opt/mmit/bin/mmit-ntp-apply` and the `mmit-ntp.path` unit, which runs the helper whenever that file changes.
(The MMIT service can't use sudo itself because its capability bounding set blocks setuid; a sudoers rule for the helper is also added
so an admin's shell, or a service without that restriction, can run it.) The helper writes `/etc/chrony/sources.d/mmit.sources`,
comments out the distro `pool` lines and reloads chrony. The page shows chrony tracking (reference, stratum, offset, RMS) and each
source's state; "Test servers" sends one SNTP query to each. `/health` shows DB, disk, NTP sync/offset, load and uptime.
NTP needs outbound UDP 123.

## RMF: SSP, POA&M, OSCAL and eMASS (`/grc`)
Define information systems (FIPS 199 C/I/A, LOW/MODERATE/HIGH NIST SP 800-53 Rev 5 (Release 5.2.0) baseline, eMASS ID, ATO dates, boundary) and
common-control-provider systems. The inheritance editor sets each control to System-Specific, Hybrid or Common (with a
provider). Common controls take the provider's status and narrative; Hybrid keeps both parts. Bulk-apply by family.
Boundary assets feed the POA&M: their open findings (and risk acceptances) are mapped to a control (STIG CCI→800-53 when known,
otherwise RA-5/SI-2/CM-6/CM-7). Due dates follow the system's remediation rule (CISA BOD 26-04, FedRAMP 2026, custom days, or the
old 30/90/180 windows); see `docs/FEDERAL_COMPLIANCE.md`.
Exports: OSCAL 1.2.3 JSON SSP, POA&M and assessment results. Each export is checked against NIST's official OSCAL 1.2.3 JSON schemas (response header `X-OSCAL-Valid`; `/grc/{id}/oscal-check` shows any errors), and eMASS
bulk-import workbooks (Control Information, POA&M). Nothing is uploaded to eMASS automatically. Roles: ISSO edits; Auditor
(new group) is read-only.

## Continuous monitoring and SPRS (`/conmon`, `/sprs`)
**ConMon:** for an RMF system and month, the page and package report open, new, closed and overdue findings by risk (overdue uses the
system's remediation rule), POA&M changes vs the prior month, and deviation requests (false positive, risk adjustment,
operational requirement, vendor dependency). The requester can't approve their own request. Approved DRs set the finding's disposition and the
POA&M flags. The `.zip` package holds the Integrated Inventory Workbook, scan summary + overdue, POA&M (Open/Closed sheets, FedRAMP
columns), deltas, DRs, the OSCAL POA&M and a README. Nothing is submitted to FedRAMP, the agency or the 3PAO.
**SPRS:** all 110 NIST SP 800-171 Rev 2 requirements with DoD Assessment Methodology v1.2.1 weights (5/3/1, total 313, minimum
−203; 3.5.3 and 3.13.11 partial = 3; no SSP = no score; N/A = met). Live score while editing, saved history with a trend chart,
changes vs the previous assessment, xlsx export. You post the score to SPRS yourself.

## Approvals and e-signatures (`/approvals`)
CAB change steps, risk acceptance, POA&M approval, ISSO fix sign-off and ConMon deviation requests all go through one e-sign service.
**Separation of duties:** the requester can't sign their own item, and nobody can sign two steps of the same change.
**E-signature:** the signer re-enters their password (checked against the bcrypt hash, or LDAP). Five failures in 15 minutes lock
e-signing for that user, and every failure is audited.
**Record:** each record holds a UTC timestamp, the signer's username and full name, the signature meaning, the decision, a SHA-256 of
the object snapshot, and `prev_hash` → `hash` chaining. The record hash is signed with Ed25519. The server key is Fernet-encrypted in settings,
and the public key is at `/approvals/pubkey.pem`.
**Verifying:** `/approvals/verify` re-walks the chain and checks every signature. `/approvals/ledger.json` (ISSO/Auditor only, audited)
exports the ledger.
**Admin switch:** an Admin can turn the policy off (audited), but it is on by default.

## Orgs / tenancy foundation, API and webhooks (`/orgs`, `/apidocs`)
**Tenancy v2 (staged):** see `docs/TENANCY.md` for guarantees, locked modules, bootstrap, and migration inventory.
**Global administrator** is `users.platform_admin` (explicit; one-time exact Admin-group migration via `tenancy_legacy_admin_promoted`, then never recalculated). **Tenant administrator** is org role `tenant_admin`. No membership + no flag = fail-closed. Per-tenant roles:
`tenant_admin`, `isso`, `operator`, `readonly`. Multi-customer ISSOs use multiple memberships (union + intentional child subtree only).
`db.q()` / `db.ex()` rewrite org-scoped and asset-linked tables; NULL `org_id` is not tenant-visible and is never auto-assigned.
Creates require an explicit `org_id` for tenant users. **Product rule:** every business module is tenant-accessible + MSP global admin sees all; temporary 403s are gaps not final design. IPAM + **DCIM (shared facility)** + topology unlocked. System-only: host NTP `/settings/time`, MMIT self-backup `/settings/backup`, `/ha`. Coverage: `MODULE_ACCESS` / `docs/TENANCY.md`. Dry-run: `scripts/tenancy_inventory_dry_run.py`.
**Delegated admins:** `tenant_admin` manages their subtree (users, memberships, API clients, webhooks). Asset remapping is platform-admin only.
**API:** OAuth2 client credentials at `POST /oauth/token` (HTTP Basic or form). Scopes are `assets:read`, `findings:read`, `grc:read`
and `esign:read`. Tokens last 1 hour, are stored hashed, and are limited to the client's org (no global clients).
The spec is `/api/v1/openapi.json` (OpenAPI 3.1) and the human-readable docs are at `/apidocs`.
**Client secrets** are bcrypt-hashed and shown once.
**Webhooks:** JSON POSTs for `alert.*`, `esign.created` and `ping`, with 3 tries and a delivery log. Each POST carries the header
`X-MMIT-Signature: t=<unix>,v1=<hex HMAC-SHA256(secret, "<t>.<body>")>`. Signing secrets are Fernet-encrypted and shown once.
An org's webhook receives only events from its own subtree.

## SSO, SCIM and CAC/PIV (`/settings/sso`)
All of these are optional, and local password login always stays on.
- **OIDC:** authorization code flow with PKCE (S256), plus state and nonce. The ID token is checked against the IdP's JWKS (signature, issuer, audience, expiry).
  The client secret is stored Fernet-encrypted.
- **SAML 2.0:** SP-initiated login with an HTTP-Redirect AuthnRequest and an HTTP-POST ACS.
  - The assertion must be signed; signxml checks it against the configured IdP certificate.
  - Only the signed XML is read, which blocks signature-wrapping (XSW) attacks.
  - Checks: Issuer, Audience, Recipient, Destination, NotBefore/NotOnOrAfter (2-minute clock skew) and InResponseTo. Assertion IDs can't be replayed.
  - DTDs are refused, and IdP-initiated logins are rejected.
  - SP metadata is published at `/sso/saml/metadata`.
- **CAC/PIV:** nginx verifies the client certificate. The app trusts the certificate headers only when nginx's proxy key comes with them.
  The EDIPI comes from the CN or the UPN SAN, and an admin must link it to a user.
- **SCIM 2.0** (`/scim/v2`, bearer token stored hashed):
  - Users: list with a filter, get, create, replace, patch and delete. Delete deactivates the account and keeps its history.
  - Groups: list, get, and patch membership.
  - ServiceProviderConfig and ResourceTypes.
- **Lockout protection:**
  - SSO and SCIM can never sign in as, or change, a local account.
  - IdP groups map to MMIT groups, and mapping to Admin needs a separate opt-in for each method.
  - SCIM refuses to deactivate or demote the last active Admin.
  - A deactivated user's sessions end immediately.

## Credentialed vulnerability scanning (`/vulnscan`)
- **Collectors:**
  - SSH: dpkg, rpm or apk inventory plus `/etc/os-release`, using a password or a private key. Each host's key is pinned on first use; if it changes, the scan of that host stops until an Admin resets the pin.
  - WinRM: installed programs from the registry plus the OS build. TLS verification is on by default.
  - Credentials are stored Fernet-encrypted and are never shown again.
- **Scale:**
  - Hosts are scanned in a configurable worker pool (default 16, max 128).
  - Identical (ecosystem, package, version) entries are looked up once across all hosts, in batches of 1,000, and cached for 24 hours.
  - Scans can run on a schedule (every N hours) or on demand. The interval defaults to 0 (off) until an operator sets it.
- **Matching:**
  - Online: OSV.dev `querybatch`.
  - Offline (air-gapped): an imported OSV JSON or zip feed, matched locally using Debian, RPM and Alpine version ordering.
  - "Both" combines the two.
  - Product rules (CSV) cover Windows and third-party software.
- **Prioritization:**
  - Inputs: CVSS v3 or v4 base score (computed from the vector), EPSS probability and percentile from FIRST (API or an imported `epss_scores` CSV), and CISA KEV.
  - P1 = KEV, or CVSS ≥ 9 and EPSS ≥ 0.1.
  - P2 = EPSS ≥ 0.1, or CVSS ≥ 7 and EPSS ≥ 0.01.
  - P3 = CVSS ≥ 4. P4 = everything else.
  - Risk = CVSS × (1 + 10 × EPSS), plus 50 if the CVE is in KEV.
- **Findings:**
  - Each finding shows the installed and fixed versions. A finding becomes Fixed automatically when a later scan no longer sees it. ISSO can mark findings Accepted or False positive.
  - Export as CSV or JSON. Findings are also linked into the asset's CVEs, so the CVE, POA&M and report pages include them.

## MMIT backup, restore and HA (`/settings/backup`)
- **Backups:**
  - Each backup contains a consistent SQLite snapshot (online backup API, integrity-checked) plus the data directory: keys, session secret, CA and certificate keys, evidence, attachments and content. A SHA-256 manifest lists every file.
  - Backups run on a schedule (default every 24 hours) and the newest N are kept (default 14). Files are mode 0600 and stored in `data/mmit-backups`.
  - A passphrase can be set to encrypt them (scrypt + Fernet).
- **One-click restore:** Admin only. It needs a password re-entry and the word RESTORE typed in.
  - The archive is validated first: only expected paths, matching checksums, `integrity_check`, and at least one local Admin.
  - A pre-restore safety backup is taken, then the data is copied into the live database while the server keeps running.
  - You can also restore from an uploaded file, for DR or a new server.
- **Downloads:** Admin only and audited. They include the server keys.
- **Postgres option:** after each backup, the whole database is mirrored into the PostgreSQL schema `mmit`. It's built in `mmit_new` and swapped in one transaction, for reporting or an off-box copy. SQLite stays the live database.
- **HA (warm standby):**
  - The primary issues a standby token, stored hashed.
  - The standby pulls an encrypted snapshot every N seconds and restores it, keeping its own HA settings. It's read-only and returns 503 for changes.
  - `/ha/health` returns 200 only on the active primary, for keepalived or a load balancer.
  - Promote needs a password re-entry. Recovery point (RPO) = sync interval; failover time (RTO) = health-check failover time.

## License compliance (SAM) — /licenses
Effective license position per product from credentialed-scan software, SCCM/Intune/Jamf CSV imports and manual rows. Device, named-user, core (per-processor/per-server minimums) and seat metrics; active vs expired entitlements; exposure ($ shortfall) and shelfware; prohibited software; daily alerts; ELP CSV/JSON export. Roles: Finance/Server edit; Auditor/ISSO/PM view. Multi-tenant: shared product catalog plus per-tenant products, entitlements, inventory, named-user assignments and host cores; global admins see all tenants or filter one; checks run per tenant.

## NetFlow / IPFIX / sFlow — /flows
Collector on UDP 2055 (NetFlow v5/v9/IPFIX) and 6343 (sFlow v5). Sampling scale-up, per-minute interface and conversation aggregation, bandwidth graphs, top talkers/applications, sFlow counter-based interface bps, exporter allow-list, retention setting.

## TLS syslog + CEF — /logs
RFC 5425 syslog over TLS on TCP 6514 (`ITOPS_SYSLOG_TLS_PORT`; cert from `ITOPS_SYSLOG_TLS_CERT`/`_KEY` or self-signed next to the DB; optional client-cert CA via setting `syslog_tls_client_ca`). ArcSight CEF messages are parsed (header + extension with escapes), CEF severity mapped to syslog severity, and searchable with `cef:src=10.1.1.5`, `cef:suser=bob`, `cef:vendor=Palo`.

## File integrity monitoring — /fim
Enroll a host to get a one-time token and install command; bash (Linux) and PowerShell (Windows) push agents hash watched paths hourly. First report = baseline; added/modified (hash, mode, owner)/deleted files become events with alerts (Critical for critical paths), are copied into the log store, and are reviewed/accepted to re-baseline. Silent-agent alert. Roles: ISSO/Server/Security edit, Auditor view.

## DCIM device library + PDU polling — /dcim/library, /dcim/pdus
~40 seeded models (Dell, HPE, Cisco, Palo Alto, Fortinet, Juniper, Aruba, NetApp, Pure, APC, generic panels) with U size, depth, typical watts and ports; add or CSV-import more; the rack "Place a device" form pre-fills from a model. PDUs are polled over SNMP (APC rPDU2, Raritan PX2/PX3, ServerTech Sentry4, Eaton ePDU, Vertiv/Geist, or custom OID × multiplier) every N minutes; load feeds rack power %, history sparkline, alerts at 90 % (High) and over 100 % (Critical) of derated circuit capacity.

## IPAM VRFs, DNS & DHCP
- Subnets carry a VRF; duplicate/overlap checks are per-VRF. IPs can store a MAC.
- /ipam/dns: forward/reverse DNS audit against IPAM, BIND zone and Windows DNS PowerShell exports.
- /ipam/dhcp: scopes, lease import (ISC, Kea CSV, Windows CSV), conflict detection, reservation exports (ISC/Kea/Windows).

## SBOM & vendor risk
- /sbom: upload CycloneDX/SPDX JSON, components matched to the OSV feed (offline or online), per-vendor criticality/data/attestation/assessment scoring (0-100), daily alerts for overdue assessments, expired attestations and critical SBOM vulns. JSON at /api/sbom/summary.

## Mobile on-call
- /m/oncall: phone-sized page showing your on-call status, open pages with big Acknowledge/Resolve buttons, who is on call with tap-to-call, and your shifts for the next 14 days. Auto-refreshes every minute.

## UI cleanup
- Sidebar page filter (press / to focus, Enter opens first match); plain buttons styled consistently, delete buttons in red; wide tables scroll on small screens; tapping outside closes the mobile sidebar; DCIM library/PDUs and DNS/DHCP added to the nav.

## ServiceNow-style lists
- /tickets and /changes default to a dense list: TKT/CHG numbers, sortable columns, per-column filters (text, =exact, !=not), keyword search, removable filter breadcrumbs, 20/50/100 paging, row checkboxes with bulk set-state (and assign for tickets). The previous card views stay under the Cards toggle (?view=cards).
- Ticket and change records use a ServiceNow-style form: sticky header (number, state, Update = save + back to list, Save = stay, Related actions menu), two-column field grid (edit short description, description, priority/type/risk, state, group, assignee, planned window), tabs for Notes/Work notes, Related, Approvals, Affected CIs/Impact (changes) and History.
- App-wide compact enterprise styling: neutral grays, smaller type scale, tighter tables/cards/forms, slimmer header and sidebar (status/accent colors unchanged). KB panel on ticket/change moved into the Related tab.

## Device STIG/CIS checklist — /devices/{id}/checklist
STIG Viewer-style page per device (linked from the device page). Left pane: every assigned STIG and CIS control with status counts and filters (status, CAT, CIS Level 1/2, benchmark, search); Manual tag for controls without an automated check. Right pane: requirement/discussion, check and fix text (CIS audit/remediation from imported PDFs), status (Open / Not a Finding / N/A / Not Reviewed), finding details, comments, artifacts (config line, command output, evidence note, file upload) with reviewer and timestamp; manual controls take an attestation. **Pull current artifacts** runs the agentless collector (API/SSH creds) and stores timestamped output, failing gracefully when the device is unreachable. Snapshots (manual or on each pull) can be compared side by side (status and artifact changes). Exports: .ckl/.cklb per benchmark, CSV (CIS or all). Edit: ISSO/Admin/Server/Network; others view.

### STIG review carry-forward (Rule Version + check digest)
When a STIG revision is re-imported, prior reviews carry forward only when both the **Rule Version** (`ctrl_id` / Rule_Ver) and a **SHA-256 digest of normalized check content** still match — the same keying approach documented by NUWCDIVNPT STIG Manager (reimplemented in Python; ReviewParser.js is **not** embedded). Changed check text flags the prior review for **re-review**; unchanged rules can be applied with **Carry reviews forward** on the device checklist. Reviews live in tenant-scoped `stig_reviews` (org via the asset). CKL/CKLB import now also writes the modern checklist + review keys (legacy findings path kept); tenants cannot auto-create foreign hosts on import — create/assign the asset in CMDB first. XCCDF uploads store digests for later carry-forward.

## Major Incident Reports (MIR) — /mir
NOC/SOC major incident notifications. Settings at /mir/settings: command center name/phone/email/DL/address separately for NOC and SOC, and distribution lists per account and NOC/SOC. Each MIR has a Source (NOC or SOC; SOC adds incident category and CISA/US-CERT reported Y/N + time). Create from scratch or from a ticket (prefills account, priority, group, CI, related ticket/change). Sections 1–11 (account, short description, impact location, business impact/priority/SLA, executive summary, cause + related change, assignment group, timeline with appendable triage entries, problem management, related tickets, POCs, attendees, bridge details with DD:HH:MM outage/bridge durations in ET). Issue Initial / Interim N / Final; subject is `MIR - <account short> - <short desc> - <version>`; each issued version's HTML is stored unchanged. Sending uses the SMTP settings under Settings (`smtp_host`, port, TLS, user/password, from); without SMTP, or if sending fails, the version is still stored and offered as .html/.eml download. Final closes the MIR. List view matches tickets.

## Firewall compliance helpers (Palo Alto / FortiGate)
See `docs/COMPLIANCE_PALO_FORTI.md`. Deterministic config rules (`NET_RULES` / `CIS_ONLY`) produce MATCH/MISMATCH/MISSING artifacts on the device checklist. Manual evidence plans are allowlisted READ-ONLY dry-runs and never auto-pass. Config artifacts are redacted before storage. No CIS PDFs or invented STIG V-IDs are shipped.



## Navigation
Left-menu items are listed alphabetically (case-insensitive, by displayed label) within each section; section order is fixed (ITSM, Assets / DCIM, Monitoring, Security / Compliance, Ops, Reports, Admin). Admin-only items remain hidden from non-admins.

## Firewall rule analyzer — Retrieve config (FortiGate API 403 shows access-profile/Trusted Hosts guidance; VIP/SSL-VPN/geography objects resolve; version falls back when `#config-version` is blank)
On-demand read-only pull of PAN-OS / FortiGate running config into `/fwrules`, trying the device's saved connections in order (backup connection, API, SSH) with per-method outcomes. See `docs/FWRULES_RETRIEVE.md`.

## Config backups — Edit / switch method / Delete connection
On a device's Config-backup page (`/netcfg/{asset}`), writers see the connection's method, host:port, credential reference (vault name/kind + SSH username, or "device credential") and an Auth status (*Configured* / *Not configured* with the fix). **Edit connection** switches API ↔ SSH (or manual), picks a saved credential from the device's own organization (blank = keep current; "clear" is an explicit checkbox), and edits port/interval/paused — versions, baseline and schedule are preserved; then **Pull now** retries. The required login/key is checked before saving and before each pull (status `NOT CONFIGURED: …`, no connection attempted, no implication that a credential is wrong). **Delete connection** (confirmation required) removes only the scheduled connection; saved versions, baseline, drift history, the CMDB asset and all credentials are kept. Readonly members get 403 and never see credential references; other tenants get 404; requests must be same-origin. Secrets are never displayed.

Credentials are method-strict: an SSH connection uses its selected vault credential or the device's **SSH** device credential — never the device's API token. (Before PR #8, an SSH connection with no vault credential fell back to the API device credential, sent no username/password, and paramiko reported `SSHException: No authentication methods available`.)

## FortiGate SSH login banner (opt-in)
FortiGate SSH pulls (Config backups and Retrieve config) use a bounded interactive session: wait for the CLI prompt → send the one allow-listed read-only command (`show full-configuration`) → advance the `--More--` pager with a space (session only; no console/paging setting is changed) → finish when the CLI prompt returns and no more data arrives. Nothing is sent before the CLI prompt is recognised.

If the firewall shows a login banner that must be accepted — FortiOS prompt `(Press 'a' to accept):` — enable **Accept FortiGate login banner (SSH)** under *Edit connection* (per connection, off by default, writers only, tenant-scoped). MMIT then answers `a` to that exact prompt **once**. Any other prompt (e.g. `(y/n)`), a repeated banner, a second password prompt, a stall mid-output or exceeding 280 s stops the pull with a clear message; the previous backup/analysis is kept. With the option off, a banner produces "NOT CONFIGURED/Not configured: … enable 'Accept FortiGate login banner'". This is not host-key verification (host-key handling is unchanged) and changes nothing on the firewall. The option lives on the Config-backup connection; Monitoring SSH device credentials do not carry it.

## Agent install behind a proxy / CDN
The proxy/CDN in front of the public hostname can refuse agent requests before they reach MMIT. On 2026-11-06 a probe from the MMIT server through the public MMIT hostname with Python's default client identification returned Cloudflare HTTP 403 `error code: 1010`, and the user's failed enrollments do not appear in MMIT's nginx/app logs. Whether that is the only cause of the user's original 403 was not established. MMIT does **not** change its client identification to get past such a block: use the server's internal URL as `MMIT_SERVER` (works — verified by the user on another host), or have the proxy administrator explicitly allow agent access to `/api/agent/*`. Enrollment failures now print one actionable line (token invalid/expired/used, proxy/CDN block, unreachable) instead of a traceback, and the Linux installer stops without creating the service. Generated commands use `curl -fsSL -k` when "insecure TLS" is chosen and `curl -fsSL` otherwise (earlier wizard output `-fsSL-k` was rejected by curl).


### Config backup authorization
Every `/netcfg` mutation and sensitive read (upload, pull, baseline approve, drift acknowledge/open-change, raw version view, diff, download, pin, retention, connection edit/delete) requires Network or ISSO **and** access to the device's owning org. Writes need a non-read-only tenant role; other tenants get 404 (no existence leak); unassigned devices are global-admin only; logged-out users are redirected. Upload no longer creates versions for foreign assets (INSERT was previously unscoped).

### Config backup storage (local, phase 1)
Network config backups (`/netcfg`) are stored on the MMIT server as normalized text versions (volatile lines removed, SHA-256 dedup). Per device:
- **Checked — unchanged:** an identical pull stores no new copy; status says which version it matched.
- **Download:** `⬇ Download` on each version gives the stored normalized text as an attachment (`no-store`, `nosniff`). It is not a native device backup image. Requires Network/ISSO and a non-read-only role in the device's org; other tenants get 404.
- **Retention:** *Keep last N changed versions* (1–1000; blank = keep all). Applied after the next new version is saved. Never deleted: the newest version, any baseline (current or historic), pinned versions, versions tied to a change, versions referenced by an open drift record (and, by default, closed drift versions — `protect_closed_drift`). Existing connections keep everything after upgrade; new connections default to 14. Last cleanup is shown on the page.
- **Pin / Unpin** a version to exempt it from retention.
- **Not yet available:** off-server copies (S3-compatible first, then Azure Blob / Oracle Object Storage), copy queue and verification, remote retention. No destination settings, uploads or cloud requests exist in this release.

### Config offsite S3-compatible copy (phase 1)
- **Destinations** (`/netcfg/destinations`): label, bucket, optional https endpoint, prefix, access/secret keys (encrypted at rest; UI shows present only). Path-style addressing for MinIO/HCP-style endpoints. **Test connection** puts/reads/deletes a unique object under `_connection-test/`.
- Per device: **Also copy each new backup to** None (default) or a same-owner destination. Changing destination does not re-route already-queued copies (destination revision is snapshotted).
- Queue states: pending → leased → verified, or failed with plain error + Retry. Verification = download/readback SHA-256 must match the stored version (ETag is not trusted as MD5).
- Pending/failed copies block local keep-N prune of that version. Local last-good always kept.
- **Not in this release:** Azure Blob, Oracle Object Storage, remote retention/deletion, live AWS account testing in CI (filesystem stub only).

### Projects (multi-tenant)
Projects, tasks, RACI, time entries and MS Project/Excel export are org-scoped. Tenants only see their org's projects; global admins see all (including unassigned legacy rows). Create requires choosing an organization (tenants) or optional org (global admin).

### Cloud & FinOps (multi-tenant)
Cloud accounts belong to an organization. Tenants only see their accounts, resources, costs, recommendations and exports. Sync uses that account's encrypted credentials after an ownership recheck. FOCUS CSV import creates accounts in the chosen org. Live AWS/Azure/GCP calls need real read-only keys you provide; tests use `ITOPS_CLOUD_STUB`.

### Finance (multi-tenant)
Contracts, budgets and FY budget-vs-actual are organization-scoped. Cloud spend in the finance view comes only from that org's cloud accounts; EOL hardware forecast from that org's assets. Circuits not linked to a CMDB asset are left out of tenant Network totals (they remain visible to global admins on the circuits page).

### Customer setup & legacy assignment
Global administrators get a guided **/setup/customer** wizard (name → first tenant admin create/attach → optional starter notes) that is resumable and idempotent on customer name. **/setup/assign** lists NULL-org rows by module with counts/filters, dry-run preview (including linked child notes), explicit confirm, audit log, and undo. Nothing is auto-assigned; tenants receive 403. Circuits have no org_id and are listed as not assignable until linked to an asset.

### POA&M tracker (DoW template)
Tenant-scoped Plan of Action & Milestones modeled on the DoW workbook (`poam_template.xlsx`). Create a POA&M per customer/system with ISSM header fields, owning technical resource, and an assigned ISSO (must be an ISSO user in MMIT; one ISSO may serve multiple customers). Items use the 13 DoW columns; milestones and milestone changes keep history; completing an item moves it to the Completed sheet. Optional create-from-finding and asset link. XLSX export fills the template (open + completed sheets); CSV export available. Read-only tenants cannot write; exports are org-scoped.

## Vendor lifecycle (EOL) lookup — `/assets/{id}/lifecycle`
**Look up lifecycle** matches **hardware** (vendor + model) and **OS/firmware version** separately. Results normalize to End of Sale, End of Software Updates, End of Support, and overall EOL — each row keeps the vendor's original term, source URL, and checked-at time. A **preview** must be accepted (selected fields only); nothing auto-writes the CMDB. Optional checkbox updates `eol_date` from selected Overall EOL (hardware preferred).

Sources: [endoflife.date](https://endoflife.date) API (MIT) for OS products (PAN-OS, FortiOS, …); curated/importable hardware table for Palo Alto / Fortinet from their official published EOL pages (`app/p4/data/lifecycle_hw.json`); Cisco EoX API adapter **off by default**, needs the operator's own credentials (MMIT never creates them), stub-tested. Optional scheduled refresh flags changed dates without applying them. Tenant-scoped via the asset's org.

## Lifecycle data depth + bulk lookup
Curated official-source hardware tables expanded for Palo Alto, Fortinet FortiGate, Cisco (EoX fallback), Meraki, SonicWall, plus portal stubs for Ubiquiti/Dell/HPE/Aruba/Juniper. Assets list: **Look up lifecycle for selected** → bulk preview → accept-selected only.

## Guided empty states (lists)
Assets, tickets, findings, scans, firewall analyses, and config-backup lists show a short recovery card when empty (what to do next + links). Flash `msg` query params render on assets/tickets where missing before.

## Regression harness
`tests/run_all.sh` / `tests/baseline.sh` include lifecycle, STIG carry-forward, guided UX, and tenancy KB/status suites; crawl discovers library/checklist links.

### DISA STIG official import (Oct 2026 library)
- Fetches `U_SRG-STIG_Library_*.zip` from `dl.dod.cyber.mil` (public; no login).
- Frameworks stamp provenance: `source_url`, `content_sha256`, `release_label`.
- High-value MSP coverage imported/verified: Windows Server 2022, Windows 11, RHEL 9, Ubuntu 22.04/24.04, Cisco IOS-XE Router/Switch (NDM/RTR/L2S), FortiGate NDM+Firewall.
- Palo Alto firewall NDM/ALG/IDPS STIGs were **not** present in the October 2026 public compilation (only PAN Prisma Cloud Compute); individual URL probes 404 — not invented.
- CIS Benchmarks remain license-gated (user upload only).
- E2E: `tests/e2e_stig_official_import.py` + `tests/fixtures/stig/mini_library_oct2026.zip` (subset of official library).

## About, Legal, Diagnostics, full backup
- `/about` — version, git commit, build date, schema version, install ID, uptime, attributions. Footer links.
- `/legal` — draft freeware AS IS notice covering Matt, contributors, and third parties (GitHub, Grok, etc.). Global admins acknowledge on first login; installers require typing ACCEPT or `MMIT_ACCEPT_LICENSE=yes` (recorded in `license_accepted.txt`).
- `/diagnostics` (global admin) — health checks with plain-English fixes + redacted support zip (`summary.html` included).
- Settings → Backup: one-click encrypted **Download full backup**; restore-from-file shows a preview summary before apply (auto pre-restore backup). Automated tests use temp-only restore — never overwrite live TEST.

### Lifecycle curated hardware depth (Aruba / Dell / Forti / UI / HPE)
- Aruba: official EOS/EOSL notice PDFs (310/300/303P/220/3810/2915-2920) + Warranty Quick Reference OCT-2024 Active/EOS-Planning rows.
- Dell: iDRAC9 14G End of Software Maintenance 2027-02-01 from KB 000178016; no model-wide PowerEdge EOSL invented.
- Fortinet: FortiCare lifecycle spreadsheet is login-gated — existing SKU rows retained with re-verify note.
- Ubiquiti help.ui.com returned 403; HPE Support Center PCN login-walled — empty curated entries with source notes (no invented dates).

### Device checklist + remediation loop polish
- `/devices/{id}/checklist` is tenant-isolated on every route (view/edit/pull/snapshot/export); pull uses read-only collectors only and never auto-marks Compliant.
- Finding → ticket/change stamps `org_id` (+ asset_id on tickets) and routes to the asset `owner_group` (device engineer). Closing a linked change still queues verification rescan; ISSO sign-off unchanged.
- Evidence package download is tenant-gated. "Can't apply a fix?" creates a formal POA&M item from the finding + evidence package path (optional new plan), with full finding-event audit. No email, no automatic device pushes.

### License (Apache-2.0)
- Top-level `LICENSE` (Apache-2.0), `NOTICE` (copyright Matt (firehuge) 2026 + STIG Manager MIT attribution), `THIRD_PARTY_LICENSES` (Python deps + server/container OS package flags).
- About / Legal / install acceptance reference Apache-2.0 §§ 7–8.
- Container copies license files and sets `org.opencontainers.image.licenses=Apache-2.0`; server installer installs them under `/opt/mmit`.

## Per-customer report (PR #36)
- `/reports/customer` — global admin or tenant admin picks one customer + date range and generates an on-demand HTML report (print to PDF) plus XLSX download.
- Sections: device health/uptime, findings compliance posture (open + closed in range), POA&M, EOL risk, expiring certificates (≤60 days), config backup status, tickets and changes.
- Tenant-isolated via `org_id` / asset ownership; platform admin filters explicitly. No email, no schedules — download only.
- E2E: `tests/e2e_customer_report.py`.

## Isolated run_all dependable (PR #35)
- `tests/run_all.sh` classifies each suite PASS / FAIL / SKIP-with-reason; free collector ports; cloud stub forced; finale-aware classification (optional NOTE lines do not false-SKIP).
- NIST catalog suites use small official-derived fixtures under `tests/fixtures/nist/` with `PROVENANCE.md`.
- Env-dependent suites (SNMP sim, syslog/flow ports, live SSH/firewall, selfbackup path, alert sinks) stub or skip with a clear reason. Goal: 0 unexplained failures.

## Help guide — guided flows (PR #37)
Operator help under `docs/help/` fleshed for no-MSP-experience readers: getting started (checklist, customer setup, assign), tenancy, lifecycle/EOL, POA&M, diagnostics/support zip, full backup/restore. Links only to real routes; no invented behavior.

## Safe upgrade path (PR #38)
- Semantic version in `VERSION` / `app/meta.py` (`0.20.0`) and `CHANGELOG.md`.
- `install/server/upgrade.sh` and `install/container/upgrade.sh`: preflight (integrity, disk), automatic DB + app backup, apply, health check, automatic rollback on failure. No telemetry.
- About → Check for updates: opt-in, off by default, read-only GitHub Releases lookup (no install ID / telemetry). Draft notes under `docs/releases/*-DRAFT.md` — do not tag until asked.
- Docs: `docs/UPGRADING.md`. Isolated upgrade/rollback test: `tests/test_upgrade_rollback.sh`.

## CVE / patch posture (PR #39)
- `/posture/cve` — per-customer open CVE view from vulnscan findings + asset_cves (CVSS buckets, KEV filter, age, fixed-in).
- Tenant-isolated; links to findings remediation, POA&M, and vuln scan. **Never installs patches automatically.**
- E2E: `tests/e2e_cve_posture.py`.

## Hardening push — `/harden`
Pick failed compliance checks on a device, preview the exact change, confirm, and MMIT applies it with a snapshot, re-checks, and records a run you can revert exactly. Supported: Palo Alto standalone (direct), Panorama-managed firewalls (via the Panorama template, pushed to that one serial, refused unless the template is In Sync), Panorama itself, and FortiGate. Requires a separate write credential (`api_write`) on the device; scans never use it. Already-compliant settings are skipped. Foreign config/commit locks stop the run. Least-privilege write roles: PAN-OS custom admin role with XML API config/op/commit only; FortiGate access profile with System read-write and everything else read, trusted host = the MMIT server.

## Click-only agent self-update (0.34.0)

- **Where:** Monitoring > Add Agent (/monitoring/agents). The Agents table shows each agent's version with a badge. **current** means the agent runs the server's agent version (2.4.0 for Linux, macOS and Windows). **Update available (→ 2.4.0)** comes with either *remote update ready* or *Re-run installer once to enable 1-click remote updates*. A queued update shows *update queued*.
- **Who:** global admins see **Update agent** (per agent) and **Update all outdated**. Both buttons are CSRF-protected and audit-logged. Other users see no buttons. agent_update can't be queued from /patching.
- **How:** a click queues an agent_update job in the existing pull queue (patch_jobs), and the agent picks it up on its next outbound HTTPS 443 check-in. The job carries target_version, sha256, size and /api/agent/script/<py|windows>. The agent downloads the script with its own key. It refuses on a SHA-256, version, path or syntax mismatch and leaves the running script untouched. Otherwise it keeps <script>.bak-<old version>, swaps the file in atomically and reports Done. Linux and macOS restart through systemd or launchd. Windows starts the new version on the next scheduled run.
- **Never automatic:** no schedule, startup hook or check-in queues agent_update.
- **Older agents (< 2.4.0):** these have no self-update handler. Re-run the installer once (same one-line command), and every later update is one click.
- **Linux service:** User=mmit-agent (never root), ProtectSystem=strict, ReadWritePaths=/etc/mmit-agent /opt/mmit-agent. /opt/mmit-agent is owned by mmit-agent. The optional root patch helper runs a root-owned copy in /usr/local/lib/mmit-agent.

