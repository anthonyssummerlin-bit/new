# Matt's Master IT Tool (MMIT) — Public Beta

**Version 0.36.0-beta.1 · Public Beta · Apache-2.0 · free and open source**

MMIT is a self-hosted IT operations platform: one web app that gives every part of an IT shop (network, servers, security, service desk, finance and leadership) a single pane of glass fed by live data. It replaces a pile of separate tools with one install you control.

> **Beta notice:** MMIT works and is tested in a lab, but it is still in beta and changing quickly. Try it in a lab or a small environment first, keep backups, and please send feedback through GitHub issues. MMIT is provided as-is (see [LICENSE](LICENSE) and [install/LEGAL_NOTICE.txt](install/LEGAL_NOTICE.txt)).

## Who it is for

| You are… | MMIT helps you… |
|---|---|
| Finance / TBM | See cost by customer and service, licenses, renewals, cloud spend and end-of-life spending |
| Homelabber | Inventory, monitor and back up everything in your lab from one place |
| IT manager | Track tickets, changes, projects, risk and spend, with reports for leadership |
| Network engineer | Back up configs, build IPsec tunnels, map topology, review firewall rules, track IPs and circuits |
| Security / ISSO team | Run scans, track CVEs and findings, STIG / CIS / NIST checklists, POA&M and audit evidence |
| Server engineer | Agents, software inventory, patch status, certificates and automation |
| Solo IT admin | Run a full service desk, CMDB and monitoring stack without buying 20 tools |

## Quick start

Pick one. All three run the same app. Commands are copy-paste ready; change the port if 8080 is taken.

### Container / Docker (or Podman)

```bash
git clone https://github.com/firehuge/network-tools.git && cd network-tools/mattsmasterittool
bash install/container/install-container.sh --accept-license --port 8080
# open http://127.0.0.1:8080/  (add --bind 0.0.0.0 to reach it from other machines)
# remove:  bash install/container/install-container.sh --uninstall [--purge-data]
```

For TLS on 443 with nginx in front: `cd install/container && MMIT_ACCEPT_LICENSE=yes docker compose up -d --build` (see [install/container/README.md](install/container/README.md)). The app runs as the non-root user `mmit` and keeps its data in the `mmit-data` volume (`/data`).

### Linux (Debian / Ubuntu / Fedora / RHEL / Rocky / Alma)

The installer needs Python 3.10 or newer. On RHEL / Rocky / Alma 9 (system Python 3.9) it installs python3.12 with dnf automatically.

```bash
git clone https://github.com/firehuge/network-tools.git && cd network-tools/mattsmasterittool
# Full install: nginx TLS on https://<server>/, NTP and update helpers
sudo bash install/server/install.sh --accept-license
# Or app only on a custom port (no nginx; nothing else on the server changed)
sudo bash install/server/install.sh --accept-license --standalone --port 18080 --prefix /opt/mmit-test --service mmit-test
# Uninstall:  sudo bash install/server/install.sh --uninstall [--prefix /opt/mmit-test --service mmit-test] [--purge-data]
```

Options: `--port` (`MMIT_PORT`), `--prefix`, `--service`, `--bind`, `--standalone`, `--skip-content`, `--uninstall`, `--purge-data`. Run `install.sh --help` for details.

### Windows (Server 2019 / 2022 / 2025, Windows 10 / 11)

Needs [Python 3.10+](https://www.python.org/downloads/windows/) installed for all users. In an **elevated** PowerShell from the extracted folder:

```powershell
powershell -ExecutionPolicy Bypass -File install\server\install-windows.ps1 -AcceptLicense -Port 8080
# custom folder / port:  -InstallDir C:\mmit-test -Port 18080 -TaskName "MMIT Test"   (add -OpenFirewall and -Bind 0.0.0.0 for LAN access)
# uninstall:             -Uninstall -InstallDir C:\mmit-test -TaskName "MMIT Test" [-PurgeData]
```

It creates a virtual environment and a Scheduled Task that starts MMIT at boot as `NT AUTHORITY\LocalService` (not an administrator).

### Tested platforms

What the maintainers installed and checked live in a lab (not vendor certification). Alphabetical.

| Platform | Linux / Windows installer | Container installer | Agent | Last tested |
|---|---|---|---|---|
| Fedora 45 Server (SELinux enforcing) | Live-tested: `install.sh` (dnf), service runs as `mmit`, clean uninstall | Live-tested: rootless Podman 6.2, runs as uid 999 | Live-tested (Linux agent 2.4.x) | 2026-12-11 |
| Rocky Linux 9.9 (RHEL 9 family; SELinux enforcing, firewalld on) | Live-tested: `install.sh --standalone` (dnf); the system Python is 3.9, so the installer adds python3.12; service runs as `mmit`, clean uninstall, 0 SELinux denials | Live-tested: rootless Podman 5.8, runs as uid 999 | Live-tested: OS facts, `rpm` package inventory, `dnf check-update` and security advisories | 2026-12-12 |
| Rocky Linux 10.3 (RHEL 10 family; SELinux enforcing, firewalld on) | Live-tested: `install.sh --standalone` (dnf), service runs as `mmit`, clean uninstall, 0 SELinux denials | Live-tested: rootless Podman 6.1, runs as uid 999 | Live-tested: OS facts, `rpm` package inventory, `dnf check-update` and security advisories | 2026-12-12 |
| Ubuntu 24.04 LTS | Live-tested: `install.sh --standalone` (apt), service runs as `mmit`, clean uninstall | Live-tested: Docker 29, runs as uid 999 | Live-tested (Linux agent 2.4.x) | 2026-12-11 |
| Windows Server 2025 | Live-tested: `install-windows.ps1`, Scheduled Task as LocalService, clean uninstall | Not applicable | Live-tested (Windows agent 2.4.x) | 2026-12-11 |

AlmaLinux and RHEL 9 / 10 use the same dnf and SELinux paths as Rocky Linux and are expected to work, but were not installed separately. Debian 12 / Ubuntu 22.04 use the same apt path as Ubuntu 24.04.

### After installing

1. Open the address the installer printed. A fresh install has no default password: you are sent to **/setup/first-admin** to create the platform admin.
2. Follow **Admin → First-run checklist**.
3. Read the [User Guide](docs/USER_GUIDE.md).

### Get the latest version and verify it

- **Get the latest version:** <https://github.com/firehuge/network-tools/tree/main/mattsmasterittool>
- Releases are tagged `mmit-v<version>` on [network-tools Releases](https://github.com/firehuge/network-tools/releases) with the source bundle (`.tar.gz` and `.zip`), `SHA256SUMS.txt`, and for signed releases `SHA256SUMS` + `SHA256SUMS.sig`.
- Verify before installing:

Download the release files into one folder, then run these commands from that folder:

```bash
tar -xzf mattsmasterittool-0.36.0-beta.1.tar.gz     # unpacks mattsmasterittool-0.36.0-beta.1/ (holds scripts/sign_sums.py)
sha256sum -c --ignore-missing SHA256SUMS.txt        # every file you downloaded must say OK
sha256sum -c --ignore-missing SHA256SUMS            # same check against the signed list
python3 mattsmasterittool-0.36.0-beta.1/scripts/sign_sums.py --pubfile mmit-release-ed25519.pub verify SHA256SUMS SHA256SUMS.sig
```

- `SHA256SUMS.txt` lists the SHA-256 of the download bundle: `mattsmasterittool-0.36.0-beta.1.tar.gz`, `mattsmasterittool-0.36.0-beta.1.zip` and `mmit-release-ed25519.pub`.
- `SHA256SUMS` is the **signed** list used by the in-app **Check for updates** button: `mmit-src-0.36.0-beta.1.tar.gz`, `release.json` and `mmit-release-ed25519.pub`. `SHA256SUMS.sig` is its Ed25519 signature.
- `--ignore-missing` skips files you chose not to download (for example the `.zip` if you only took the `.tar.gz`). Any file you did download must still say **OK**; a `FAILED` line means do not install.
- The last command checks the signature with the public key. It prints `verified with ...` when the signature is good. Put `--pubfile` **before** `verify`, as shown, because some Python versions can reject options placed after the command. If you unpacked the `.zip` instead, use the same path inside it.

  On Windows: `Get-FileHash -Algorithm SHA256 <file>` and compare with the line in `SHA256SUMS.txt`.
- Already running MMIT? Platform admins click **Check for updates** in the footer. MMIT accepts only releases signed with its pinned key.

## Security and design highlights

- **Non-root web app.** Linux and container installs run as the system user `mmit`; Windows runs as `NT AUTHORITY\LocalService`. Root helpers (NTP, approved updates) are root-owned and live outside the app folder.
- **Encrypted credential vault.** Device passwords, API keys, SSH keys, IPsec PSKs and tokens are encrypted at rest and never shown in full again.
- **Click-only updates.** MMIT and agent updates happen only when an admin clicks, and are checked by signature and SHA-256.
- **Everything OFF by default.** Scans, discovery, certificate checks, topology refresh, CMDB sync, patching and config exports never run at startup or in the background until you turn on a schedule.
- **Outbound-443 pull agents.** Server agents call home over HTTPS 443, so no inbound ports open on your servers. Firewalls and appliances are monitored agentlessly (Device API, read-only account, SSH, SNMPv3 only).
- **RBAC, tenants and audit.** Role-based menus and page checks, strict customer (tenant) isolation, CSRF protection on every browser action, login lockout, optional MFA / SSO / CAC, and a tamper-evident audit log.

## What's inside

Every section links to its chapter in the [User Guide](docs/USER_GUIDE.md).

| Section | What you get |
|---|---|
| [Admin](docs/USER_GUIDE.md#5-admin) | Users and roles, customers and API clients, Settings, SSO / CAC, backup and HA, time sync, diagnostics, About and updates |
| [Assets & Network](docs/USER_GUIDE.md#6-assets--network) | CMDB and Master CMDB Sync, software inventory, config backups and Git / FTP / SFTP export, IPAM / DHCP / DNS, IPsec tunnels, topology map with Visio / SVG / PNG export, certificates and auto-renewal, DCIM, circuits, lifecycle / EOL |
| [Monitoring](docs/USER_GUIDE.md#7-monitoring) | Agents for servers and PCs (Linux, macOS, Windows) with 1-click self-update, agentless monitoring for firewalls and appliances (Device API, SSH, SNMPv3), logs / SIEM, backup jobs |
| [Operations](docs/USER_GUIDE.md#8-operations) | Server patching, Ansible automation, cloud and FinOps, finance, TBM cost showback, licenses, property, SBOM and vendor risk, vendors and support cases, contacts |
| [Reports](docs/USER_GUIDE.md#9-reports) | Report library with an in-browser viewer and export, customer reports, CVE posture |
| [Security & Compliance](docs/USER_GUIDE.md#10-security--compliance) | Scans, CVEs and findings, STIG / CIS / NIST checklists and OSCAL, POA&M, RMF / SSP, ISSO remediation loop, credential vault, privileged access, file integrity, firewall rule analyzer, audit log and evidence packages |
| [Service Desk](docs/USER_GUIDE.md#11-service-desk) | Tickets, ITIL 4 changes and change calendar, service catalog, knowledge base, major incidents, on-call, projects, status page |

The guide also covers [first-time login and setup](docs/USER_GUIDE.md#2-first-time-login-and-setup), [users and roles](docs/USER_GUIDE.md#3-users-roles-rbac-and-customers), [agents and 1-click self-update](docs/USER_GUIDE.md#12-agents-and-1-click-self-update), [checking for updates](docs/USER_GUIDE.md#13-check-for-updates-upgrading-mmit), [safety defaults](docs/USER_GUIDE.md#14-safety-defaults-what-never-runs-on-its-own) and [troubleshooting](docs/USER_GUIDE.md#15-troubleshooting).

## Supported devices

The full live list (alphabetical, built from the connector code) is on **Admin → About** in the app. Agents: Linux, macOS, Windows. Agentless: firewalls, switches, routers, load balancers, hypervisors and appliances from major vendors through Device API, SSH and SNMPv3.

## Ports

| Port | Use |
|---|---|
| 2055/udp | NetFlow / IPFIX |
| 443 / 80 | Web UI through nginx (Linux full install, compose) |
| 5514/udp + tcp | Syslog |
| 6343/udp | sFlow |
| 6514/tcp | Syslog over TLS |
| 8080 (or your port) | Web app (standalone, container, Windows) |

## More documentation

- [User Guide](docs/USER_GUIDE.md): every page, step by step
- [Network patching](docs/NETWORK-PATCHING.md): firmware compliance, vendor support, Palo Alto and FortiGate upgrades, lab live-verification
- [Upgrading](docs/UPGRADING.md)
- [Container install](install/container/README.md) · [Linux install notes](install/server/INSTALL.md)
- [Security policy](SECURITY.md) · [Changelog](CHANGELOG.md)

## Feedback and contributing

MMIT is built in the open and grows with its users. Open an issue with features you want, bugs you hit (include the version from **About**), or how a part of your business should be designed in the tool.

## License

Apache License 2.0. See [LICENSE](LICENSE), [NOTICE](NOTICE) and [THIRD_PARTY_LICENSES](THIRD_PARTY_LICENSES).
