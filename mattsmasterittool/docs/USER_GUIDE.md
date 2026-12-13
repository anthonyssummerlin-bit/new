# Matt's Master IT Tool (MMIT) — User Guide

**Version 0.35.0-beta.3 · Public Beta.** This guide walks through every part of MMIT in plain language. You do not need to be an IT expert: each page below says **what it does**, **who uses it**, **how to use it step by step**, and **tips and safety defaults**.

> MMIT is in public beta. It is free, open-source (Apache-2.0) and provided as-is. Try it in a lab first, keep backups, and send feedback.

## Contents

- [1. Before you start: key ideas](#1-before-you-start-key-ideas)
- [2. First-time login and setup](#2-first-time-login-and-setup)
- [3. Users, roles (RBAC) and customers](#3-users-roles-rbac-and-customers)
- [4. Finding your way around](#4-finding-your-way-around)
- [5. Admin](#5-admin)
- [6. Assets & Network](#6-assets--network)
- [7. Monitoring](#7-monitoring)
- [8. Operations](#8-operations)
- [9. Reports](#9-reports)
- [10. Security & Compliance](#10-security--compliance)
- [11. Service Desk](#11-service-desk)
- [12. Agents and 1-click self-update](#12-agents-and-1-click-self-update)
- [13. Check for updates (upgrading MMIT)](#13-check-for-updates-upgrading-mmit)
- [14. Safety defaults (what never runs on its own)](#14-safety-defaults-what-never-runs-on-its-own)
- [15. Troubleshooting](#15-troubleshooting)
- [16. Glossary](#16-glossary)

## 1. Before you start: key ideas

- **Single pane of glass.** Assets, monitoring, tickets, changes, security and cost live in one place and link to each other. A CVE links to the asset, the asset links to its ticket, the ticket links to the change that fixed it.
- **Agents for servers, agentless for appliances.** Servers and PCs (Linux, macOS, Windows) run a small MMIT agent that calls home over HTTPS 443. Firewalls, switches and appliances are never given an agent: MMIT reads them through their API, a read-only service account, SSH or SNMPv3.
- **Nothing runs by surprise.** Scans, discovery, syncs, patching and exports run only when you click a button or turn on a schedule. Every schedule ships OFF.
- **Everything is audited.** Logins, changes, exports and approvals are written to a tamper-evident audit log.

## 2. First-time login and setup

1. Install MMIT (see the [README](../README.md#quick-start); the [Tested platforms](../README.md#tested-platforms) table lists the operating systems checked live, including Rocky Linux 9 and 10). The installer prints the address, for example `https://mmit.example.com/` (Linux full install) or `http://127.0.0.1:8080/` (standalone, container, Windows).
2. Open the address in a browser. A fresh install has **no default password**: you are sent to **/setup/first-admin**.
3. Create the platform admin: username, a password of at least 12 characters with letters and digits, and your email.
4. Sign in. Open **Admin → First-run checklist** and work through it:
   - **Change the initial admin password** if you used a temporary one: click your name (top right) → **Change password**. Any user can change their own password; admins can reset anyone's from **Admin → Settings → Users**.
   - Set **Admin → Settings → Server URL** to the address agents and users will use (for example `https://mmit.example.com`). Agent install commands use it.
   - Check **Admin → Time / NTP**.
   - Take a first backup in **Admin → Backup & HA**.
5. Add your first server (**Monitoring → Add Agent**) or device (**Monitoring → Add Device**).

## 3. Users, roles (RBAC) and customers

**Groups (roles)** decide what each person can open. A user can have several. In alphabetical order:

| Group | Typical person | Can do |
|---|---|---|
| Admin (platform admin) | MMIT owner | Everything, including Settings, users, updates and all customers |
| Auditor | Internal/external assessor | Read-only access to evidence, audit log and compliance; accounts can expire |
| Customer | Requester at a customer | Short, request-focused menu: tickets, catalog, knowledge base, status page |
| Finance | Finance / TBM | Costs, licenses, property, cloud spend, EOL |
| Help Desk | Service desk agent | Tickets, catalog, on-call, status page |
| ISSO | Security officer | Findings, compliance, approvals, POA&M, audit |
| Network | Network engineer | Network devices, configs, IPsec, topology, firewall rules |
| PM | Project / program manager | Projects, reports, POA&M views |
| Server | Server / systems engineer | Servers, agents, patching, software |

**Create a user:** Admin → Settings → **Users & groups** → **Add user** → pick groups → Save. Prefer the least access that lets the person do their job.

**Customers (tenants):** MSPs and multi-department shops create one customer per organisation in **Admin → Customers & API**. Customer users see only their own records. The customer picker at the top of the page lets staff with access to several customers view one or many at once. Single-company installs can ignore customers.

## 4. Finding your way around

- The **left menu** has seven sections in alphabetical order; each opens into one alphabetical list. You only see pages your role can open.
- Lists work like ServiceNow: sort by clicking a column, filter in the column header, save a view, select rows for bulk actions, export to CSV/Excel.
- **Light / Dark / System** theme buttons are at the top right.
- The footer shows the version, **About**, **Get the latest version**, and (for admins) **Check for updates**.

## 5. Admin

Pages in this section: [About](#about) · [API docs](#api-docs) · [Assign existing records](#assign-existing-records) · [Auditor accounts](#auditor-accounts) · [Backup & HA](#backup--ha) · [Customer setup](#customer-setup) · [Customers & API](#customers--api) · [Diagnostics](#diagnostics) · [First-run checklist](#first-run-checklist) · [Legal](#legal) · [Settings](#settings) · [SSO / SCIM / CAC](#sso--scim--cac) · [System health](#system-health) · [Time / NTP](#time--ntp)

### About

`/about`

- **What it does:** Shows the MMIT version (0.35.0-beta.3, Public Beta), build date, git commit, the Supported devices table (alphabetical, built from the live connector code) and the **Get the latest version** link to the public `network-tools` folder.
- **Who uses it:** Everyone; platform admins also see **Check for updates**.
- **How to use it:**
  1. Open **Admin → About**.
  2. Read the version and build date before you ask for support.
  3. Use **Supported devices** to see which collection methods (Device API, SNMPv3, SSH, agent) each vendor supports.
- **Tips / safety defaults:** Include the version and commit from this page in every bug report.

### API docs

`/apidocs`

- **What it does:** Interactive OpenAPI documentation of MMIT's REST API (read APIs, OAuth2 client credentials, webhooks).
- **Who uses it:** Platform admins and integrators.
- **How to use it:**
  1. Open **Admin → API docs**.
  2. Create an API client under **Customers & API** first.
  3. Try calls with the client token; every call is audited.
- **Tips / safety defaults:** Give each integration its own API client so you can revoke it alone.

### Assign existing records

`/setup/assign`

- **What it does:** Maps records that have no customer (assets, tickets, findings) to the right customer in bulk.
- **Who uses it:** Platform admins of multi-customer (MSP) installs.
- **How to use it:**
  1. Open **Admin → Assign existing records**.
  2. Filter, select rows, pick a customer, click **Assign**.
- **Tips / safety defaults:** Single-company installs can ignore this page.

### Auditor accounts

`/auditors`

- **What it does:** Creates time-limited, read-only Auditor accounts that expire automatically.
- **Who uses it:** Platform admins and tenant admins.
- **How to use it:**
  1. Open **Admin → Auditor accounts** and click **Add auditor**.
  2. Pick the customer(s) and an expiry date.
  3. Send the auditor the sign-in link out of band.
- **Tips / safety defaults:** Auditors can read evidence and the audit log but cannot change anything.

### Backup & HA

`/settings/backup`

- **What it does:** Takes a single all-in-one backup file of MMIT (database, keys, settings), restores it, and optionally copies backups to S3, Azure Blob or other object storage. Also shows warm-standby / HA status.
- **Who uses it:** Platform admins.
- **How to use it:**
  1. Open **Admin → Backup & HA**.
  2. Click **Back up now** and download the file to a safe place.
  3. Optional: add an off-box destination and test it.
- **Tips / safety defaults:** Backups contain encrypted secrets; keep the file as safe as the server itself. Off-box copies are OFF until you configure them.

### Customer setup

`/setup/customer`

- **What it does:** A guided wizard that collects a new customer's sites, contacts, networks and preferences in one pass.
- **Who uses it:** Platform admins onboarding a customer.
- **How to use it:**
  1. Open **Admin → Customer setup**.
  2. Fill each step; required fields are marked.
  3. Finish to create the customer and its starter records.
- **Tips / safety defaults:** You can come back later; nothing is emailed to the customer.

### Customers & API

`/orgs`

- **What it does:** Creates customers (tenants), their admins, and OAuth2 API clients.
- **Who uses it:** Platform admins.
- **How to use it:**
  1. Open **Admin → Customers & API**.
  2. Click **Add customer**, then add users or a tenant admin.
  3. Under **API clients**, create a client and copy the secret (shown once).
- **Tips / safety defaults:** Tenant isolation is enforced on every page: customer users only ever see their own records.

### Diagnostics

`/diagnostics`

- **What it does:** Health of background workers, database size, recent errors, and a downloadable support bundle with secrets removed.
- **Who uses it:** Platform admins.
- **How to use it:**
  1. Open **Admin → Diagnostics**.
  2. Review red items first.
  3. Click **Download support bundle** when asked for logs.
- **Tips / safety defaults:** The support bundle redacts passwords, keys and tokens.

### First-run checklist

`/setup/checklist`

- **What it does:** A step list of everything a new install should do: admin password, Server URL, time sync, first backup, first agent, first device.
- **Who uses it:** Platform admins on day one.
- **How to use it:**
  1. Open **Admin → First-run checklist**.
  2. Work top to bottom; each item links to the right page.
  3. Items turn green when done.
- **Tips / safety defaults:** Nothing on the list starts a scan or schedule by itself.

### Legal

`/legal`

- **What it does:** The Apache-2.0 license, NOTICE, third-party licenses and the as-is legal notice you accepted at install.
- **Who uses it:** Everyone.
- **How to use it:**
  1. Open **Admin → Legal**.
- **Tips / safety defaults:** MMIT is free, open-source software provided as-is.

### Settings

`/settings`

- **What it does:** Server URL (used in agent install commands and links), email/SMTP, webhook, alerting, LDAP / Active Directory, users and groups, and the audit trail of settings changes.
- **Who uses it:** Platform admins.
- **How to use it:**
  1. Open **Admin → Settings**.
  2. Set **Server URL** to the address agents and users reach (for example `https://mmit.example.com`).
  3. Add users, assign groups (roles), and save.
- **Tips / safety defaults:** Use groups for access; avoid giving everyone Admin.

### SSO / SCIM / CAC

`/settings/sso`

- **What it does:** Optional single sign-on (SAML / OIDC), SCIM user provisioning and CAC/PIV smart-card login. Username/password login stays on by default.
- **Who uses it:** Platform admins.
- **How to use it:**
  1. Open **Admin → SSO / SCIM / CAC**.
  2. Enter your identity provider metadata and test with one user.
  3. Enable when the test works.
- **Tips / safety defaults:** Keep one local break-glass admin in case the identity provider is down.

### System health

`/health`

- **What it does:** A simple status page of MMIT services and collectors, readable by every signed-in user.
- **Who uses it:** Everyone.
- **How to use it:**
  1. Open **Admin → System health**.
- **Tips / safety defaults:** For deeper detail, platform admins use Diagnostics.

### Time / NTP

`/settings/time`

- **What it does:** Sets the NTP servers the MMIT server syncs to (default NIST with Google as backup).
- **Who uses it:** Platform admins.
- **How to use it:**
  1. Open **Admin → Time / NTP**.
  2. Pick servers and save; status shows the current offset.
- **Tips / safety defaults:** Accurate time matters for certificates, logs and audit evidence.

## 6. Assets & Network

Pages in this section: [Certificate Automation](#certificate-automation) · [Certificates](#certificates) · [Circuits](#circuits) · [CMDB](#cmdb) · [CMDB Sync (Master CMDB Sync)](#cmdb-sync-master-cmdb-sync) · [Config backup export (Git / FTP / SFTP)](#config-backup-export-git--ftp--sftp) · [Config backups](#config-backups) · [Data center (DCIM)](#data-center-dcim) · [DCIM model library](#dcim-model-library) · [DHCP](#dhcp) · [DNS audit](#dns-audit) · [Edge devices past end of support](#edge-devices-past-end-of-support) · [IPAM](#ipam) · [IPsec tunnels](#ipsec-tunnels) · [Lifecycle / EOL](#lifecycle--eol) · [NetFlow / sFlow](#netflow--sflow) · [PDU power](#pdu-power) · [Software inventory](#software-inventory) · [Switch ports](#switch-ports) · [Topology map](#topology-map)

### Certificate Automation

`/certauto`

- **What it does:** Issues and renews certificates automatically (ACME / Let's Encrypt, your private CA, or AD CS) and installs them on supported targets (IIS, F5, Palo Alto, FortiGate, HAProxy, Tomcat and more).
- **Who uses it:** Network, Server and ISSO teams.
- **How to use it:**
  1. Open **Assets & Network → Certificate Automation**.
  2. Add a CA / ACME account, then a certificate job with its target.
  3. Click **Run now** to test; renewals happen only on the schedule you set.
- **Tips / safety defaults:** Renewal schedules are OFF until you enable them per job. Private keys are stored encrypted.

### Certificates

`/certs`

- **What it does:** Inventory of every certificate MMIT finds (TLS endpoints, agents, devices) with expiry dates and alerts.
- **Who uses it:** Network, Server, ISSO.
- **How to use it:**
  1. Open **Assets & Network → Certificates**.
  2. Add hosts to check or let agents report local certificates.
  3. Sort by **Expires** to see what needs attention.
- **Tips / safety defaults:** The certificate check schedule (`certmon_schedule`) is OFF by default; use **Check now** or turn the schedule on.

### Circuits

`/circuits`

- **What it does:** Tracks WAN / internet circuits: carrier, circuit ID, sites, cost, renewal date, support number and up/down status.
- **Who uses it:** Network and Finance.
- **How to use it:**
  1. Open **Circuits**, click **Add circuit**, fill the form.
- **Tips / safety defaults:** Link each circuit to its edge device so outages show the carrier details.

### CMDB

`/assets`

- **What it does:** The configuration management database: every server, PC, firewall, switch, cloud VM and appliance, with owner, site, serial, OS, hardware/OS EOL, software, patches, certificates and linked tickets/changes.
- **Who uses it:** Everyone (edit rights depend on role).
- **How to use it:**
  1. Open **Assets & Network → CMDB**.
  2. Use the search box and column filters; save views you use often.
  3. Click an asset to see its full record, **Installed software**, **Patch status**, and **Sync Now**.
  4. Add assets by hand, by CSV import, by agent, or by Device API/SNMP/SSH.
- **Tips / safety defaults:** Hand-typed fields are protected: syncs never overwrite them unless an admin turns on the overwrite option.

### CMDB Sync (Master CMDB Sync)

`/cmdb/sync`

- **What it does:** One button that pulls fresh data from every source (Agents, Certificates, Device API, SNMP, SSH, Topology) and fills in the CMDB. Includes run history, CSV export and an optional schedule.
- **Who uses it:** Platform admins.
- **How to use it:**
  1. Open **Assets & Network → CMDB Sync** (or click **Sync All to CMDB** on CMDB / Monitoring).
  2. Tick the sources you want (alphabetical list).
  3. Click **Sync all to CMDB** and watch the run; open a run to see each changed field.
  4. On a single asset, use **Sync Now** after a change (for example after upgrading a server's OS).
- **Tips / safety defaults:** The schedule (every 4/6/12/24 h, daily or weekly) is OFF by default and never runs at startup.

### Config backup export (Git / FTP / SFTP)

`/netcfg/exports`

- **What it does:** Copies stored configs off the MMIT server to Git (HTTPS token or SSH deploy key), FTP/FTPS (explicit TLS by default) or SFTP (password or key with pinned host key), in `<prefix>/<site>/<vendor>/<device>/YYYY/MM/DD/` folders plus a `latest` file for easy diffs.
- **Who uses it:** Platform admins.
- **How to use it:**
  1. Open **Assets & Network → Config backup export**.
  2. Click **Add destination**, choose Git, FTP/FTPS or SFTP, fill the form.
  3. Click **Test connection**, then **Sync now**.
- **Tips / safety defaults:** Unchanged configs are skipped (SHA-256), credentials are redacted from errors, and per-destination schedules are OFF by default.

### Config backups

`/netcfg`

- **What it does:** Pulls and stores running configs from firewalls, routers and switches, shows diffs between versions, and flags changes made without an approved change.
- **Who uses it:** Network and ISSO.
- **How to use it:**
  1. Open **Assets & Network → Config backups**.
  2. Pick a device with saved credentials, click **Pull now**.
  3. Open two versions and click **Compare**.
- **Tips / safety defaults:** Configs may contain secrets; access is role-limited and every view is audited.

### Data center (DCIM)

`/dcim`

- **What it does:** Racks, rack elevations, devices per U, power and cable/port connections.
- **Who uses it:** Network, Server, Help Desk.
- **How to use it:**
  1. Open **Data center (DCIM)**, add a site and racks.
  2. Drag devices into rack units; add cables between ports.
- **Tips / safety defaults:** Use **DCIM model library** to add device shapes and sizes.

### DCIM model library

`/dcim/library`

- **What it does:** Catalog of device models (height in U, power draw, ports) used by DCIM.
- **Who uses it:** Network, Server.
- **How to use it:**
  1. Open the library, add or edit a model.
- **Tips / safety defaults:** Accurate power values make the PDU view meaningful.

### DHCP

`/ipam/dhcp`

- **What it does:** Read-only view of DHCP scopes and leases collected from supported servers.
- **Who uses it:** Network, Server, Help Desk.
- **How to use it:**
  1. Open **DHCP**, pick a scope.
- **Tips / safety defaults:** Use with IPAM to find conflicts.

### DNS audit

`/ipam/dns`

- **What it does:** Checks forward/reverse DNS records against IPAM and the CMDB and lists mismatches.
- **Who uses it:** Network, Server.
- **How to use it:**
  1. Open **DNS audit**, click **Run audit**.
- **Tips / safety defaults:** Runs only when you click it.

### Edge devices past end of support

`/assets/lifecycle/edge`

- **What it does:** Lists internet-facing edge devices (firewalls, VPN, routers) that are past vendor end of support.
- **Who uses it:** Network, ISSO, Finance, Auditors.
- **How to use it:**
  1. Open the page; export to CSV for leadership.
- **Tips / safety defaults:** Pair with Lifecycle / EOL to plan replacements.

### IPAM

`/ipam`

- **What it does:** IP address management: subnets, VLANs, utilization and per-address owners.
- **Who uses it:** Everyone (edit by role).
- **How to use it:**
  1. Open **IPAM**, add a subnet, then click it to see addresses.
- **Tips / safety defaults:** Discovery sweeps run only when you start them or schedule them.

### IPsec tunnels

`/ipsec`

- **What it does:** Builds site-to-site IPsec tunnels: customer worksheet, matching CLI for both ends (Cisco, Fortinet, Palo Alto and more), and tunnel status. PSKs are encrypted at rest and visible to admins only.
- **Who uses it:** Network.
- **How to use it:**
  1. Open **IPsec tunnels**, click **New tunnel**.
  2. Fill local/peer addresses (for example `203.0.113.10` and `198.51.100.20`) and protected networks.
  3. Export the worksheet for the other party, copy the generated CLI, then track status.
- **Tips / safety defaults:** The tool warns when a vendor does not support the chosen encryption.

### Lifecycle / EOL

`/assets/lifecycle/eol`

- **What it does:** Hardware and OS end-of-life dates for every asset (hardware EOL is N/A for VMs), with colour-coded warnings.
- **Who uses it:** Network, ISSO, Server, Finance.
- **How to use it:**
  1. Open **Lifecycle / EOL**.
  2. Click **Look up** on an asset to fetch vendor dates, then accept or edit them.
- **Tips / safety defaults:** Lookups only run when clicked.

### NetFlow / sFlow

`/flows`

- **What it does:** Receives NetFlow v5/v9/IPFIX and sFlow and shows top talkers and conversations.
- **Who uses it:** Network, ISSO.
- **How to use it:**
  1. Point your devices' flow export at the MMIT server (UDP 2055 for NetFlow, 6343 for sFlow).
  2. Open **NetFlow / sFlow** to see traffic.
- **Tips / safety defaults:** Collectors listen only for data you send them.

### PDU power

`/dcim/pdus`

- **What it does:** Power readings and capacity per PDU and rack.
- **Who uses it:** Network, Server.
- **How to use it:**
  1. Open **PDU power** and add PDUs (SNMPv3).
- **Tips / safety defaults:** Watch racks above 80 % of their rated power.

### Software inventory

`/software`

- **What it does:** Every installed package / program reported by agents, grouped by title and version across all assets, with CSV export.
- **Who uses it:** Everyone.
- **How to use it:**
  1. Open **Assets & Network → Software inventory**.
  2. Search a title to see which hosts have which version.
- **Tips / safety defaults:** Use it to find unapproved or vulnerable software.

### Switch ports

`/ports`

- **What it does:** Port-by-port status, VLAN and connected device for switches.
- **Who uses it:** Network.
- **How to use it:**
  1. Open **Switch ports**, pick a switch.
- **Tips / safety defaults:** Collected over SNMPv3 or Device API.

### Topology map

`/topology`

- **What it does:** Multi-source network map built from LLDP/CDP, ARP, routing, firewall interfaces and the CMDB, with export to Visio (.vsdx), SVG and PNG.
- **Who uses it:** Network, Server, ISSO.
- **How to use it:**
  1. Open **Topology map**.
  2. Click **Rebuild** to collect links now.
  3. Use **Export** for Visio, SVG or PNG.
- **Tips / safety defaults:** Automatic topology refresh (`topo_enabled`) is OFF by default.

## 7. Monitoring

Pages in this section: [Backup jobs](#backup-jobs) · [Logs / SIEM](#logs--siem) · [Monitoring (and Agents)](#monitoring-and-agents)

### Backup jobs

`/backups`

- **What it does:** Tracks backup jobs from your backup software and alerts on failures or missed runs.
- **Who uses it:** Server, Network, ISSO.
- **How to use it:**
  1. Open **Backup jobs**, add a job or connect a source.
- **Tips / safety defaults:** Changes are audited; access follows your role.

### Logs / SIEM

`/logs`

- **What it does:** Receives syslog (UDP/TCP 5514, TLS 6514), searches it, and raises alerts from rules. Can forward to Splunk or other SIEMs.
- **Who uses it:** Everyone (by role).
- **How to use it:**
  1. Point devices' syslog at the MMIT server port 5514.
  2. Open **Logs / SIEM** and search.
- **Tips / safety defaults:** MMIT listens on 5514 instead of 514 so it does not need root. Forward 514 → 5514 at the firewall if a device cannot change port.

### Monitoring (and Agents)

`/monitoring`

- **What it does:** Live status of every monitored asset: servers through the MMIT agent, firewalls and appliances agentlessly through Device API, read-only service accounts or SNMPv3. Includes **Add Agent**, **Add Device**, **SNMP discovery** and the agent list with **Update agent**.
- **Who uses it:** Everyone.
- **How to use it:**
  1. Open **Monitoring**.
  2. Servers/PCs: click **Add Agent (servers & PCs)**, pick Linux, macOS or Windows, click **Get install command**, run the one-liner on the server.
  3. Firewalls/appliances: click **Add Device**, pick the vendor (alphabetical), enter the API key or read-only account and test.
  4. Agents page (`/monitoring/agents`): see versions; **Update agent** or **Update all outdated** upgrades agents in one click.
- **Tips / safety defaults:** Agents talk outbound only on HTTPS 443 to MMIT (pull model). Agent updates are click-only, SHA-256 verified and keep a `.bak`. Firewalls never get an agent. SNMP is v3 only.

## 8. Operations

Pages in this section: [Automation (Ansible)](#automation-ansible) · [Cloud & FinOps](#cloud--finops) · [Contact directory](#contact-directory) · [Cost showback (TBM)](#cost-showback-tbm) · [Finance](#finance) · [License compliance](#license-compliance) · [Property register](#property-register) · [SBOM & vendor risk](#sbom--vendor-risk) · [Server patching](#server-patching) · [Update our contacts](#update-our-contacts) · [Vendors & cases](#vendors--cases)

### Automation (Ansible)

`/jobs`

- **What it does:** Runs Ansible playbooks (STIG/CIS remediation, config tasks) with preview (check mode) and approval gates.
- **Who uses it:** Server, Network.
- **How to use it:**
  1. Open **Automation (Ansible)**, pick a playbook and targets.
  2. Run **Preview** first, then request approval and run.
- **Tips / safety defaults:** Nothing runs without a click (or an approved change).

### Cloud & FinOps

`/cloud`

- **What it does:** Read-only cost and inventory for AWS (incl. GovCloud), Azure (incl. Government) and GCP.
- **Who uses it:** Finance, Server.
- **How to use it:**
  1. Open **Cloud & FinOps**, add a read-only account.
  2. Review spend, idle resources and tags.
- **Tips / safety defaults:** Use read-only credentials only.

### Contact directory

`/contacts`

- **What it does:** Master directory of customer and vendor contacts with role tags (PM, finance, network, security, ISSO, CISO…).
- **Who uses it:** Everyone.
- **How to use it:**
  1. Open **Contact directory**, add or search contacts.
- **Tips / safety defaults:** Changes are audited; access follows your role.

### Cost showback (TBM)

`/finance/tbm`

- **What it does:** Shows IT cost by customer, service and cost pool (Technology Business Management).
- **Who uses it:** Finance, PMs, leaders.
- **How to use it:**
  1. Open **Cost showback (TBM)**, pick a period.
- **Tips / safety defaults:** Costs come from assets, licenses, circuits and cloud.

### Finance

`/finance`

- **What it does:** Budgets, contracts, renewals and per-asset costs.
- **Who uses it:** Finance.
- **How to use it:**
  1. Open **Finance**, add contracts and renewal dates.
- **Tips / safety defaults:** Changes are audited; access follows your role.

### License compliance

`/licenses`

- **What it does:** Compares installed software with owned licenses and flags shortfalls.
- **Who uses it:** Finance, Server, Auditors.
- **How to use it:**
  1. Open **License compliance**, add entitlements.
- **Tips / safety defaults:** Changes are audited; access follows your role.

### Property register

`/assets/lifecycle/property`

- **What it does:** Accountable property list (tag, custodian, location, value).
- **Who uses it:** Finance, PMs, Auditors.
- **How to use it:**
  1. Open **Property register**; export for inventories.
- **Tips / safety defaults:** Changes are audited; access follows your role.

### SBOM & vendor risk

`/sbom`

- **What it does:** Imports SBOMs (CycloneDX / SPDX) and tracks vendor risk.
- **Who uses it:** Server, ISSO, Finance.
- **How to use it:**
  1. Open **SBOM & vendor risk**, upload an SBOM.
- **Tips / safety defaults:** Components are matched against CVEs.

### Server patching

`/patching`

- **What it does:** Shows pending OS/package updates per server (Ubuntu/Debian, Fedora/RHEL/Rocky/Alma, Windows) from agents, compliance by patch group, dry-runs and opt-in patch installs over the outbound-443 job queue.
- **Who uses it:** Server, ISSO, Network, Auditors, PMs.
- **How to use it:**
  1. Open **Operations → Server patching**.
  2. Pick a server or patch group and click **Dry-run** to see what would change.
  3. To allow real installs, the server's agent must be installed with `MMIT_ENABLE_PATCHING=1`; then queue **Apply**.
- **Tips / safety defaults:** Automatic patch groups are OFF by default; real installs need host opt-in.

### Network patching

**Operations > Network patching** (/netpatch; roles Network, ISSO, Server, Auditor, PM; Network and global admins change things, ISSO may also edit baselines) tracks firmware / OS versions on firewalls, switches, routers and load balancers next to Server patching. Supported vendors (alphabetical): Arista, Aruba, Check Point, Cisco ASA, Cisco FTD, Cisco IOS-XE, F5 BIG-IP, FortiGate, Juniper Junos, MikroTik, Palo Alto PAN-OS, Palo Alto Panorama, pfSense, Ubiquiti, VyOS.

- **Overview / Compliance:** every network device in the CMDB with its current version (read live from the asset's OS / firmware field, filled by SNMP, API, SSH or by hand), the matching baseline and a status: Compliant, Update Available, Behind Baseline (below the minimum supported version), Unknown Version or No Baseline. Filter by vendor or patch group.
- **Baselines:** target version, optional minimum supported version and advisory / CVE notes per vendor, optionally per model (a model-specific baseline wins over the vendor-wide one). The same tab shows which Panorama manages each Palo Alto firewall (automatic when the organization has one Panorama; pick one when there are several).
- **Patch groups:** devices, maintenance window and rollout ring (Lab, Non-Prod, Prod-Secondary, Prod-Primary). **Plan upgrades** creates plans for members behind their baseline.
- **Upgrade plans:** planned, approved, in progress, completed, rolled back or blocked. Approve needs the guardrails to pass (and a linked change to be approved), Start needs every pre-flight check ticked (config backup verified in Config backups, HA passive / standby first, licenses and content, rollback image), Complete needs every post-flight check (version, health, sessions / tunnels / routing neighbors, fresh backup) and can update the CMDB version, Roll back needs notes. Each plan has a vendor-specific step-by-step runbook (page and .txt download), a **Draft change request** button and an audit trail.
- **Guardrail:** a Panorama-managed Palo Alto firewall is never planned above its Panorama's PAN-OS version (Panorama must run an equal or higher version). Such plans are blocked until Panorama is upgraded; **Re-check guardrails** clears the block.
- **Reports:** per-device, per-group and per-vendor CSV plus a full JSON export.

MMIT never pushes firmware to, or reboots, a network device: the operator runs the runbook in the approved window and records the result.

- **Runbook detail (every vendor):** besides the pre / post-flight checklist, each runbook (plan page and .txt) lists copy-paste pre-flight CLI / GUI checks (version, free space, HA / cluster state, backups), the vendor-specific upgrade sequence (standby / passive first, manager first such as FMC before FTD or FortiManager before FortiGate, BIG-IP inactive boot volume, IOS-XE install mode), post-flight verification commands (version, HA, routing, VPN), exact rollback commands (previous boot bank, volume, image, snapshot or package downgrade) and the vendor's trial / licensing limitations. Ubiquiti is simulated / runbook only. Palo Alto runbooks keep the PAN-OS hop plan, HA sequence and pre / post-flight CLI, and add rollback commands and limitations.

- **Runbook detail (every vendor):** besides the pre / post-flight checklist, each runbook (plan page and .txt) lists copy-paste pre-flight CLI / GUI checks (version, free space, HA / cluster state, backups), the vendor-specific upgrade sequence (standby / passive first, manager first such as FMC before FTD or FortiManager before FortiGate, BIG-IP inactive boot volume, IOS-XE install mode), post-flight verification commands (version, HA, routing, VPN), exact rollback commands (previous boot bank, volume, image, snapshot or package downgrade) and the vendor's trial / licensing limitations. Ubiquiti is simulated / runbook only. Palo Alto runbooks keep the PAN-OS hop plan, HA sequence and pre / post-flight CLI, and add rollback commands and limitations.

#### Palo Alto PAN-OS and Panorama execution

Palo Alto PAN-OS firewall and Panorama plans can be run by MMIT over the XML API. Every other vendor stays runbook + compliance tracking (see **Vendor execution & limitations** on the Overview tab; Ubiquiti is simulated / runbook only).

1. Save an **API device credential** (Monitoring) with the device's API key for the firewall (standalone) or the Panorama (managed firewalls are reached only through their Panorama, so they need no key of their own).
2. Create and approve the plan, then open it. The **Hop plan** shows the computed path: same feature release = download, install, reboot; another feature release downloads its `x.y.0` base image first; multi-release jumps step through each intermediate feature release; downgrades across feature releases are flagged (load the config saved for that release). Advisories cover content, disk, HA passive-first, Panorama first and the Panorama 12.1.2+ 224 GB system disk.
3. **Run dry-run pre-flight (read-only)**: reads `show system info`, HA state, the software list and disk space (for a managed firewall: Panorama's version, `show devices all` and the firewall's facts with `target=<serial>`). Nothing is downloaded, installed or rebooted.
4. Tick every pre-flight checklist item, type **UPGRADE** (or **DOWNGRADE**) and press **Execute**. The steps table shows live progress (preflight, download_base, download_target, install, reboot, verify_online, completed / failed). On a verified finish the CMDB version is updated; then tick the post-flight checks and mark the plan completed.

Guardrails: a Panorama-managed firewall is refused on its own API (`direct_blocked`) and only runs once its Panorama is already on the target or newer; a Panorama is never downgraded below a managed firewall (downgrade the firewalls first). A failed step stops the run; run the dry-run pre-flight again before retrying. API keys are never logged, audited or shown.

### Update our contacts

`/contacts/update`

- **What it does:** Lets a customer update its own contact list.
- **Who uses it:** Customer users.
- **How to use it:**
  1. Open the page, edit, save.
- **Tips / safety defaults:** Changes are audited; access follows your role.

### Vendors & cases

`/vendors`

- **What it does:** Vendor list and pre-filled support cases (Palo Alto, Cisco, Fortinet, Splunk…) linked from monitoring issues.
- **Who uses it:** Everyone.
- **How to use it:**
  1. Open **Vendors & cases**, pick a vendor, click **Draft case**.
- **Tips / safety defaults:** MMIT drafts the case text; you submit it to the vendor.

## 9. Reports

Pages in this section: [Customer report](#customer-report) · [CVE posture](#cve-posture) · [Reports](#reports)

### Customer report

`/reports/customer`

- **What it does:** A ready-to-send report for one customer (assets, tickets, changes, posture).
- **Who uses it:** Tenant admins and platform admins.
- **How to use it:**
  1. Open **Customer report**, pick the customer and period, export PDF.
- **Tips / safety defaults:** Changes are audited; access follows your role.

### CVE posture

`/posture/cve`

- **What it does:** Trend of open CVEs by severity, age and deadline (BOD style).
- **Who uses it:** Network, ISSO, Server, Finance, Auditors.
- **How to use it:**
  1. Open **CVE posture**, filter by customer or site.
- **Tips / safety defaults:** Changes are audited; access follows your role.

### Reports

`/reports`

- **What it does:** Report library with an in-browser viewer (tiles, charts, sortable colour-coded table) and Excel/CSV/PDF export; optional scheduled delivery.
- **Who uses it:** Everyone.
- **How to use it:**
  1. Open **Reports**, pick a report, click **View**.
  2. Use **Export** for Excel/CSV/PDF.
- **Tips / safety defaults:** Report schedules are OFF until you add one.

## 10. Security & Compliance

Pages in this section: [Approvals & e-sign](#approvals--e-sign) · [Audit evidence package](#audit-evidence-package) · [Audit log](#audit-log) · [CIS attestations](#cis-attestations) · [CIS manual checks](#cis-manual-checks) · [Compliance (STIG / CIS / NIST / OSCAL)](#compliance-stig--cis--nist--oscal) · [ConMon & SPRS](#conmon--sprs) · [Control libraries](#control-libraries) · [Credential vault](#credential-vault) · [Credentialed scan](#credentialed-scan) · [CVEs](#cves) · [File integrity](#file-integrity) · [Findings](#findings) · [Firewall rule analyzer](#firewall-rule-analyzer) · [Framework rollups](#framework-rollups) · [ISSO remediation](#isso-remediation) · [Nessus / CKL import](#nessus--ckl-import) · [POA&M tracker](#poam-tracker) · [Privileged access](#privileged-access) · [RMF / SSP & POA&M](#rmf--ssp--poam) · [Scans](#scans) · [Vulnerability due dates](#vulnerability-due-dates)

### Approvals & e-sign

`/approvals`

- **What it does:** Collects approvals and electronic signatures for findings, risk acceptances and evidence.
- **Who uses it:** ISSO, Auditors, Network, Server.
- **How to use it:**
  1. Open **Approvals & e-sign**, review pending items, sign or reject.
- **Tips / safety defaults:** Every signature is recorded in the tamper-evident audit log.

### Audit evidence package

`/evidence-package`

- **What it does:** Builds a zip of evidence (configs, scans, checklists, hashes) for an audit.
- **Who uses it:** ISSO, Auditors.
- **How to use it:**
  1. Open the page, pick scope, click **Build package**.
- **Tips / safety defaults:** Each file is listed with its SHA-256 hash.

### Audit log

`/audit`

- **What it does:** Tamper-evident log of every login, change and export.
- **Who uses it:** ISSO, Auditors.
- **How to use it:**
  1. Open **Audit log**, filter by user or date, export.
- **Tips / safety defaults:** Changes are audited; access follows your role.

### CIS attestations

`/checklists/attestations`

- **What it does:** Records attestations for CIS controls that need a human answer.
- **Who uses it:** ISSO and owners.
- **How to use it:**
  1. Open, pick a benchmark, answer and attach evidence.
- **Tips / safety defaults:** Changes are audited; access follows your role.

### CIS manual checks

`/checklists/manual`

- **What it does:** Focus list of CIS checks that cannot be automated.
- **Who uses it:** ISSO, Network, Server, Auditors.
- **How to use it:**
  1. Open, work the list, mark each check.
- **Tips / safety defaults:** Changes are audited; access follows your role.

### Compliance (STIG / CIS / NIST / OSCAL)

`/compliance`

- **What it does:** Device-centric checklists for DISA STIGs and CIS Level 1/2, NIST 800-53 / 800-171 mapping, STIG Viewer `.ckl`/`.cklb` export and OSCAL output.
- **Who uses it:** ISSO, Network, Server, Auditors.
- **How to use it:**
  1. Open **Compliance**, pick a device and benchmark.
  2. Run or import a scan, review each control, attach artifacts.
  3. Export `.ckl`/`.cklb` or OSCAL for your assessor.
- **Tips / safety defaults:** Compliance content is fetched from official sources at install or later from **Control libraries**.

### ConMon & SPRS

`/conmon`

- **What it does:** Continuous monitoring dashboard and SPRS score support.
- **Who uses it:** ISSO, Auditors.
- **How to use it:**
  1. Open **ConMon & SPRS**, review monthly items.
- **Tips / safety defaults:** Changes are audited; access follows your role.

### Control libraries

`/library`

- **What it does:** Downloads or uploads compliance content (SCAP Security Guide, DISA STIG library, NIST OSCAL).
- **Who uses it:** Everyone (admins fetch).
- **How to use it:**
  1. Open **Control libraries**, click **Fetch** or upload a file.
- **Tips / safety defaults:** Changes are audited; access follows your role.

### Credential vault

`/vault`

- **What it does:** Encrypted storage for passwords, SSH keys and API tokens used by collectors and scans.
- **Who uses it:** ISSO, Server, Network.
- **How to use it:**
  1. Open **Credential vault**, click **Add secret**.
- **Tips / safety defaults:** Secrets are encrypted at rest and never shown in full after saving.

### Credentialed scan

`/vulnscan`

- **What it does:** Credentialed vulnerability scans of servers using vault credentials.
- **Who uses it:** Server, ISSO.
- **How to use it:**
  1. Open **Credentialed scan**, pick targets and a credential, click **Scan now**.
- **Tips / safety defaults:** Scans never run daily by default; schedules are opt-in.

### CVEs

`/vulns`

- **What it does:** Vulnerabilities matched to your assets, with severity, KEV status and due dates.
- **Who uses it:** Everyone.
- **How to use it:**
  1. Open **CVEs**, filter by severity or KEV, open a CVE to see affected assets.
  2. Click **Create ticket** to assign the fix.
- **Tips / safety defaults:** Changes are audited; access follows your role.

### File integrity

`/fim`

- **What it does:** Watches important files on agents and alerts on changes.
- **Who uses it:** ISSO, Server, Auditors.
- **How to use it:**
  1. Open **File integrity**, add paths to watch.
- **Tips / safety defaults:** Changes are audited; access follows your role.

### Findings

`/findings`

- **What it does:** All findings from scans, checklists and imports, with lifecycle (open → ticket → fix → verify → close).
- **Who uses it:** Everyone.
- **How to use it:**
  1. Open **Findings**, filter, open one, click **Create ticket**.
- **Tips / safety defaults:** Closing a linked change triggers a rescan so the ISSO can verify.

### Firewall rule analyzer

`/fwrules`

- **What it does:** Pulls firewall rules read-only and flags risky, unused, shadowed or overly broad rules.
- **Who uses it:** Network, ISSO.
- **How to use it:**
  1. Open **Firewall rule analyzer**, pick a firewall, click **Retrieve**.
- **Tips / safety defaults:** Changes are audited; access follows your role.

### Framework rollups

`/frameworks`

- **What it does:** Compliance roll-ups across frameworks and customers.
- **Who uses it:** Everyone.
- **How to use it:**
  1. Open **Framework rollups**.
- **Tips / safety defaults:** Changes are audited; access follows your role.

### ISSO remediation

`/isso`

- **What it does:** The remediation loop: finding → ticket → change → fix → rescan → ISSO sign-off, or an evidence package if a fix cannot be pushed.
- **Who uses it:** ISSO, Server, Network.
- **How to use it:**
  1. Open **ISSO remediation**, follow each item's stepper.
- **Tips / safety defaults:** Changes are audited; access follows your role.

### Nessus / CKL import

`/scans/imports`

- **What it does:** Imports Nessus `.nessus` files and STIG `.ckl` checklists.
- **Who uses it:** Everyone.
- **How to use it:**
  1. Open, upload the file, review the import summary.
- **Tips / safety defaults:** Changes are audited; access follows your role.

### POA&M tracker

`/poam`

- **What it does:** Plan of Action & Milestones tracking with owner and ISSO, XLSX export.
- **Who uses it:** ISSO, Network, Server, Finance.
- **How to use it:**
  1. Open **POA&M tracker**, add or import items, export XLSX.
- **Tips / safety defaults:** Changes are audited; access follows your role.

### Privileged access

`/pam`

- **What it does:** Check-out / check-in of privileged credentials with approval and logging.
- **Who uses it:** Network, Server, ISSO.
- **How to use it:**
  1. Open **Privileged access**, request a credential, return it when done.
- **Tips / safety defaults:** Changes are audited; access follows your role.

### RMF / SSP & POA&M

`/grc`

- **What it does:** RMF package support: system security plan, control implementation and POA&M.
- **Who uses it:** ISSO, Auditors.
- **How to use it:**
  1. Open **RMF / SSP & POA&M**, pick a system, fill controls.
- **Tips / safety defaults:** Changes are audited; access follows your role.

### Scans

`/scans`

- **What it does:** Discovery and vulnerability scans (nmap, OpenSCAP) with job progress.
- **Who uses it:** Everyone (run by role).
- **How to use it:**
  1. Open **Scans**, pick targets, click **Start scan**.
- **Tips / safety defaults:** No scan or discovery sweep ever runs at startup or in the background; only on click or an opt-in schedule.

### Vulnerability due dates

`/vuln-due`

- **What it does:** Due dates per vulnerability based on policy (for example BOD deadlines) and what is overdue.
- **Who uses it:** Network, Server, ISSO, Auditors, PMs, Finance, Help Desk.
- **How to use it:**
  1. Open the page, sort by **Due**.
- **Tips / safety defaults:** Changes are audited; access follows your role.

## 11. Service Desk

Pages in this section: [Change calendar](#change-calendar) · [Changes](#changes) · [Knowledge base](#knowledge-base) · [Major incidents](#major-incidents) · [On-call](#on-call) · [Projects](#projects) · [Service catalog](#service-catalog) · [Status page](#status-page) · [Tickets](#tickets)

### Change calendar

`/calendar`

- **What it does:** Calendar of scheduled changes with conflict and freeze-window detection.
- **Who uses it:** Everyone.
- **How to use it:**
  1. Open **Change calendar**, switch week/month.
- **Tips / safety defaults:** Changes are audited; access follows your role.

### Changes

`/changes`

- **What it does:** ITIL 4 change management: standard / normal / emergency changes, risk-based approvals, affected CMDB assets, backout plan, post-implementation review, and links to incidents and findings.
- **Who uses it:** Everyone (approvals by role).
- **How to use it:**
  1. Open **Changes**, click **New change**.
  2. Pick the type, add affected assets, plan, backout and window.
  3. Submit for approval; implement; close with a review.
- **Tips / safety defaults:** Config changes detected without an approved change are flagged.

### Knowledge base

`/kb`

- **What it does:** Articles and how-tos for users and staff.
- **Who uses it:** Everyone.
- **How to use it:**
  1. Open **Knowledge base**, search or add an article.
- **Tips / safety defaults:** Changes are audited; access follows your role.

### Major incidents

`/mir`

- **What it does:** NOC or SOC Major Incident Report with timeline, durations, contacts, sign-off and distribution lists (interim / final).
- **Who uses it:** ISSO, Server, Network, Help Desk.
- **How to use it:**
  1. Open **Major incidents**, click **New report**, choose NOC or SOC.
  2. Fill the timeline and impact; export or email.
- **Tips / safety defaults:** Without SMTP, the report downloads as .eml/.html.

### On-call

`/oncall`

- **What it does:** On-call rotations and paging with acknowledgement links.
- **Who uses it:** Everyone.
- **How to use it:**
  1. Open **On-call**, create a rotation, add people.
- **Tips / safety defaults:** Changes are audited; access follows your role.

### Projects

`/projects`

- **What it does:** Projects with tasks and a Gantt view.
- **Who uses it:** Everyone.
- **How to use it:**
  1. Open **Projects**, add a project and tasks.
- **Tips / safety defaults:** Changes are audited; access follows your role.

### Service catalog

`/catalog`

- **What it does:** Self-service request forms (server builds, firewall rules with multiple rows, load balancers public/private, access requests) and a form builder.
- **Who uses it:** Everyone.
- **How to use it:**
  1. Open **Service catalog**, pick a form, fill dropdowns, submit.
- **Tips / safety defaults:** Submitted requests become tickets.

### Status page

`/statuspage`

- **What it does:** Public-style service status with incidents and maintenance notices.
- **Who uses it:** Help Desk, Server, Network, ISSO.
- **How to use it:**
  1. Open **Status page**, set component status or post an incident.
- **Tips / safety defaults:** Changes are audited; access follows your role.

### Tickets

`/tickets`

- **What it does:** ServiceNow-style incidents and requests with notes, assignment, SLA, and links to changes, findings and assets.
- **Who uses it:** Everyone.
- **How to use it:**
  1. Open **Tickets**, click **New ticket**.
  2. Assign a group, add notes, link a change or asset, resolve.
- **Tips / safety defaults:** Changes are audited; access follows your role.

## 12. Agents and 1-click self-update

**Install an agent (server or PC):**
1. **Monitoring → Add Agent (servers & PCs)** (or `/monitoring/agents`).
2. Pick **Linux**, **macOS** or **Windows**; set how many machines may use the token, an optional label and site; click **Get install command**.
3. Run the one-line command on the machine (as root / administrator). The agent enrolls and appears in the CMDB within a minute.
4. Optional: add `MMIT_ENABLE_PATCHING=1` to the command to allow MMIT to apply patches on that host. Without it, inventory and dry-runs still work.

**How agents work:** the agent runs as its own low-privilege user (`mmit-agent` on Linux), connects **outbound only** on HTTPS 443, sends inventory and health, and picks up queued jobs (refresh, dry-run, update). No inbound port is opened on the server.

**Keys:** each agent has its own key. On `/monitoring/agents` use **Rotate** (the agent receives a new key on its next check-in) or **Revoke** (its next check-in is refused). Both require a signed-in admin and are CSRF-protected.

**1-click self-update:** agents show **Current**, **Update available**, **Queued** or **Re-run installer once** (very old agents). Admins click **Update agent** (one) or **Update all outdated**. The agent downloads the new script over its authenticated channel, checks the SHA-256, version and syntax, keeps a `.bak` copy, swaps atomically and restarts. Nothing updates automatically.

## 13. Check for updates (upgrading MMIT)

- Footer → **Check for updates** (platform admins). MMIT asks GitHub Releases for a newer `mmit-v*` release **only when you click**.
- A release is accepted only if its `SHA256SUMS` file is signed by the MMIT release key pinned in the app, and the download matches its hash.
- After a verified download, an admin reads the disclaimer, ticks the acknowledgement and chooses **Install now** or **Schedule later**. A root-owned helper (outside the app folder) applies it with a backup and automatic rollback if the health check fails. The web app itself never runs as root.
- Manual upgrade instead: download the release, verify it with the commands in the README section **Get the latest version and verify it** (`sha256sum -c --ignore-missing SHA256SUMS.txt`, then the signature check with `scripts/sign_sums.py --pubfile mmit-release-ed25519.pub verify ...`), and run `sudo MMIT_ACCEPT_LICENSE=yes bash install/server/upgrade.sh` (Linux), re-run `install-windows.ps1` (Windows), or re-run `install-container.sh` / `docker compose up -d --build` (container). Data is kept.

## 14. Safety defaults (what never runs on its own)

| Feature | Default |
|---|---|
| Certificate checks (`certmon_schedule`) | OFF |
| Config backup export schedules | OFF per destination |
| Credentialed / vulnerability scan schedules | OFF |
| Discovery and network sweeps | Only on click or an opt-in schedule; never at startup |
| Master CMDB Sync schedule | OFF; never at startup |
| Patch groups (automatic patching) | OFF; real installs also need host opt-in (`MMIT_ENABLE_PATCHING=1`) |
| Report schedules | None until you add one |
| Topology auto-refresh (`topo_enabled`) | OFF |
| Updates (MMIT and agents) | Click-only, signature and SHA-256 verified |

The Linux and container web app runs as the non-root user `mmit`; Windows runs it as `NT AUTHORITY\LocalService`.

## 15. Troubleshooting

| Symptom | What to check |
|---|---|
| Browser cannot reach MMIT | Linux: `systemctl status mmit` and `curl -I http://127.0.0.1:8080/login`. Windows: Task Scheduler → task **MMIT Web** and `C:\MMIT\logs\mmit.log`. Container: `docker logs mmit` / `podman logs mmit`. Check firewalls for 443 (or your custom port). |
| Port already in use | Re-run the installer with `--port 18080` (Linux/container) or `-Port 18080` (Windows). |
| "CSRF check failed" | Reload the page (the form token expired) and submit again. Do not post to MMIT from other sites. |
| Agent never shows up | On the server run the agent with `--once` to see the error; check **Server URL** in Settings, DNS, and outbound 443. Self-signed MMIT certificate? Use the insecure option only in labs. |
| Agent shows "Re-run installer once" | The agent is older than 2.4.0; re-run its install command once, then future updates are one click. |
| Device API test fails | Use a read-only API key / account; confirm the device allows the MMIT server's IP and that HTTPS/SSH is enabled. |
| SNMP shows nothing | MMIT uses SNMPv3 only. Check user, auth (SHA) and privacy (AES) settings; use **Monitoring → SNMP vendor library** for copy-paste device configs. |
| Locked out after failed logins | Wait 15 minutes, or have another admin reset the password. |
| Upgrade failed | The upgrade restores the previous version automatically; see `/opt/mmit/data/backups/upgrade/` and Diagnostics. |
| Need help | Admin → Diagnostics → **Download support bundle** (secrets removed) and open an issue on GitHub. |

## 16. Glossary

- **CMDB** — configuration management database, the list of everything you own.
- **CSRF** — a web attack where another site submits forms as you; MMIT blocks it with a per-session token.
- **EOL** — end of life / end of support.
- **KEV** — CISA Known Exploited Vulnerabilities.
- **OSCAL** — NIST's machine-readable format for security plans and assessments.
- **POA&M** — plan of action and milestones.
- **RBAC** — role-based access control.
- **STIG / CIS** — DISA Security Technical Implementation Guides / Center for Internet Security benchmarks.
- **TBM** — Technology Business Management (IT cost showback).
