# network-tools

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

Practical tools for people who run firewalls and related infrastructure: plan and trace Palo Alto Networks changes, triage
tech-support files, read GlobalProtect logs, build site-to-site IPsec for many vendors and clouds, convert configurations
between platforms, and renew TLS certificates on network devices and servers automatically. Each tool lives in its own folder with its own README, install and usage guide.

> ## Read first: [LEGAL.md](LEGAL.md)
>
> Licensed under the [Apache License 2.0](LICENSE). This summary is not legal advice.
> - **Use at your own risk. Provided AS IS, without warranty of any kind.** Review generated configurations and test in a lab
>   before production. The authors are not liable for any damages, outages, security incidents, data loss or legal issues
>   arising from use on any network. Users assume all risk and, to the extent permitted by law, **agree to indemnify and hold
>   harmless the authors**.
> - **Corporations, businesses, and state, local or federal governments:** your organization's **security team must review and approve**
>   these tools before you install or use them.
> - **Use only legally licensed products** of every vendor you touch. **Do not use these tools to violate any vendor's terms of
>   service, EULA or support agreement.**
> - You are responsible for following your own policies and every vendor's terms.
> - **Not affiliated with, endorsed, sponsored or supported by any vendor.** All trademarks belong to their owners. The full
>   list of vendors and marks referenced in the builds is in [LEGAL.md section 7](LEGAL.md#7-not-affiliated-trademarks).
>   "Lab-tested" means tested on specific versions in a personal lab, not certified by a vendor; simulated and doc-inferred
>   items are flagged.
> - This is a personal project and does not represent any employer. Third-party credits: [LEGAL.md section 9](LEGAL.md#9-third-party-and-open-source-components) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Tools

Browser tools (single HTML file, no install) are listed first, then the server and container tools; each group is alphabetical. The HTML file link opens or downloads the tool itself.

| Tool | What it is | How you run it | Docs |
|---|---|---|---|
| [**CrowdStrike Firewall Log Viewer**](crowdstrike-firewall-log-viewer/) | Offline, single-page viewer and search tool for CrowdStrike Falcon firewall event logs exported as CSV. Palo Alto Traffic-log and FortiGate-style filter bar (`src_ip eq 192.0.2.10 and dst_port eq 443 and action eq block`, CIDR, `not`, parentheses), click a cell to filter, time range with histogram, column chooser, summary widgets, detail pane, CSV export and light/dark mode. Handles hundreds of thousands of rows. Nothing is uploaded. | Open one HTML file in a browser | [Open / download the HTML file](crowdstrike-firewall-log-viewer/crowdstrike-firewall-log-viewer.html) · [README](crowdstrike-firewall-log-viewer/README.md) · [Changelog](crowdstrike-firewall-log-viewer/CHANGELOG.md) |
| [**Firewall Conversion Tool**](firewall-conversion-tool/) | Offline converter between firewall vendors through one vendor-neutral model. Sources: Palo Alto (incl. Panorama), FortiGate, Check Point, Cisco ASA and FTD, Juniper SRX, Sophos, SonicWall, Forcepoint, Barracuda, MikroTik, VyOS, pfSense and Ubiquiti. Targets: PAN-OS / Panorama, FortiOS, Cisco ASA, MikroTik, VyOS, pfSense, EdgeOS and UniFi, for virtual, cloud (same vendor's VM in a cloud) or physical models. You get interface mapping, a report labelling every item lab-tested or doc-inferred, and a cutover guide. Nothing is uploaded. | Open one HTML file in a browser | [Open / download the HTML file](firewall-conversion-tool/firewall-conversion-tool.html) · [README](firewall-conversion-tool/README.md) · [Testing](firewall-conversion-tool/docs/TESTING.md) · [Vendors](firewall-conversion-tool/docs/VENDORS.md) |
| [**FlowMapper**](flowmapper/) | Offline, single-page flow tracer: load your firewall/Panorama XML configs in the browser, trace a flow hop by hop across vsys and routers, draw diagrams and plan decommissions. Nothing is uploaded. | Open one HTML file in a browser | [Open / download the HTML file](flowmapper/pan-flowmapper.html) · [README](flowmapper/README.md) · [Install](flowmapper/INSTALL.md) · [Usage](flowmapper/USAGE.md) |
| [**GP Log Viewer**](gp-log-viewer/) | Offline viewer for GlobalProtect client logs (`PanGPA`/`PanGPS`): timeline and problem finder. Nothing is uploaded. | Open one HTML file in a browser | [Open / download the HTML file](gp-log-viewer/gp-log-viewer.html) · [README](gp-log-viewer/README.md) · [Install](gp-log-viewer/INSTALL.md) · [Usage](gp-log-viewer/USAGE.md) |
| [**IPSEC Tunnel Maker**](ipsec-tunnel-maker/) | Offline, single-page site-to-site IPsec builder: one tunnel description gives both ends' CLI, GUI steps, API calls, verify and rollback for 19 firewall and router platforms and seven cloud/SASE providers (with Terraform), Best practice or FIPS 140-3 profiles, pre-checks and an Excel record. Nothing is uploaded. | Open one HTML file in a browser | [Open / download the HTML file](ipsec-tunnel-maker/ipsec-tunnel-maker.html) · [README](ipsec-tunnel-maker/README.md) · [Install](ipsec-tunnel-maker/INSTALL.md) · [Usage](ipsec-tunnel-maker/USAGE.md) |
| [**PAN Physical Upgrade Planner**](pan-physical-upgrade/) | Offline planner for a Palo Alto firewall refresh: reads the old firewall's tech-support file, sizes the replacement, lists power, optics, cables and licenses to quote, converts the config to the new model or VM-Series, and writes a report and cutover runbook. No prices. Nothing is uploaded. | Open one HTML file in a browser | [Open / download the HTML file](pan-physical-upgrade/pan-physical-upgrade.html) · [README](pan-physical-upgrade/README.md) · [Install](pan-physical-upgrade/INSTALL.md) · [Usage](pan-physical-upgrade/USAGE.md) |
| [**TSF Reader**](tsf-reader/) | Offline triage of a PAN-OS tech-support file (`.tgz`): finds problems and summarizes the device. Nothing is uploaded. | Open one HTML file in a browser | [Open / download the HTML file](tsf-reader/pan-tsf-triage.html) · [README](tsf-reader/README.md) · [Install](tsf-reader/INSTALL.md) · [Usage](tsf-reader/USAGE.md) |
| [**Auto-Certificate-Renewal (ACR)**](auto-certificate-renewal/) · **1.0.2** | Gets TLS certificates (ACME / Let's Encrypt, Microsoft AD CS, OpenSSL CA) and installs, verifies and renews them on firewalls, load balancers, routers and web servers (PAN-OS, FortiGate, F5, Cisco, pfSense, VyOS, MikroTik, IIS, nginx, Apache, HAProxy, Tomcat). Built for 200-day and, from 2029, 47-day certificate lifetimes. | Linux (DEB/RPM or installer), Docker/Podman, Windows MSI (tested on Windows Server 2025) | [README](auto-certificate-renewal/README.md) · [Install](auto-certificate-renewal/INSTALL.md) · [What is tested](auto-certificate-renewal/docs/TESTING-STATUS.md) |
| [**Matt's Master IT Tool (MMIT)**](mattsmasterittool/) · **Public Beta 0.35.0-beta.3** | Self-hosted IT operations hub for network and security teams: asset inventory, certificate and compliance tracking, vulnerability and end-of-life posture, network configuration backup and change tracking, network-device patching (15 vendors, with live PAN-OS / Panorama and FortiGate upgrades), monitoring, reporting and role-based access in one web app. Every scheduled job is OFF until you turn it on. Beta: test it in a lab before production. | Linux server (installer), Docker/Podman container, Windows Server | [README](mattsmasterittool/README.md) · [User guide](mattsmasterittool/docs/USER_GUIDE.md) · [Install](mattsmasterittool/install/server/INSTALL.md) · [Releases](https://github.com/firehuge/network-tools/releases?q=mmit-v) |
| [**PAAT**](paat/) | Policy Automation and Analysis Tool: turns a firewall change request (FCR) into a traced, planned, approved and audited change for PAN-OS and Panorama. Web GUI, CLI and API. | Linux server or Docker/Podman container | [README](paat/README.md) · [Install](paat/INSTALL.md) · [Usage](paat/USAGE.md) |

<!-- To add a tool: add one row above (see CONTRIBUTING.md, "Adding a tool"). -->

## Your data is not included

The repository ships **no customer data and no real devices or logs**. Samples and test fixtures are synthetic (documentation-range
IPs and `example.com` names). A fresh PAAT install is an **empty system**: you create the first admin and then add your own customers,
devices and users. The single-page tools run on files you load yourself.

## Repository layout

```
paat/            PAAT (Python package, web app, Dockerfile, install.sh)
flowmapper/      FlowMapper (single HTML + build + tests)
firewall-conversion-tool/   Firewall Conversion Tool (single HTML + build + tests)
ipsec-tunnel-maker/   IPSEC Tunnel Maker (single HTML + build + tests)
tsf-reader/      TSF Reader (single HTML + build + tests)
gp-log-viewer/   GP Log Viewer (single HTML + tests)
crowdstrike-firewall-log-viewer/   CrowdStrike Firewall Log Viewer (single HTML + source + tests)
pan-physical-upgrade/   PAN Physical Upgrade Planner (single HTML + build + tests)
auto-certificate-renewal/   Auto-Certificate-Renewal, 1.0.2 (Python service, web GUI, CLI, packaging, tests)
mattsmasterittool/   Matt's Master IT Tool, Public Beta (Python web app, installers, docs, tests)
scripts/         public_guard.py: blocks private addresses, serials and customer markers
.githooks/       pre-commit hook template (enable: git config core.hooksPath .githooks)
.github/         CI: secret scan + guard + per-tool tests (path-filtered)
LICENSE  NOTICE  LEGAL.md  THIRD_PARTY_NOTICES.md  SECURITY.md  CONTRIBUTING.md
```

## Quick start

- **Single-page tools:** download the `.html` file from the tool's folder and open it in a current browser. No install. Each page's footer shows the version and build date, and a **Get the latest version** link back to this repository, so a copy that was passed around can be checked against the current file.
- **PAAT:** `cd paat && sudo ./install.sh` on Ubuntu 22.04/24.04 or Rocky/RHEL 9, or `docker compose up -d --build`. See [paat/INSTALL.md](paat/INSTALL.md). The same version stamp and link appear in the PAAT footer, and admins get a **Check for updates** page ([updating.md](paat/docs/user-manual/updating.md)).
- **Auto-Certificate-Renewal (1.0.2):** install the signed DEB/RPM/MSI from a release, run `sudo ./deploy/linux/install.sh`, or use the container. See [auto-certificate-renewal/INSTALL.md](auto-certificate-renewal/INSTALL.md). The GUI footer shows the version, build date and **Get the latest version** link; `sudo acr update` installs a newer signed release with backup and automatic rollback, and the About page has a **Check for updates** button and an opt-in **Install** button (now or at a set time) ([UPDATING.md](auto-certificate-renewal/docs/UPDATING.md)).
- **Updates:** the app tools only look for updates when you click **Check for updates** (no background checks, no telemetry), and they verify the signed checksums before using a download. The single-page HTML tools never go online.


## License

[Apache License 2.0](LICENSE). Copyright 2026 Matthew McHugh and network-tools contributors; see [NOTICE](NOTICE).
Additional terms and disclaimers (AS IS, no liability, indemnification, vendor trademarks, lab-tested vs simulated) are in
[LEGAL.md](LEGAL.md).

## Security and contributing

[SECURITY.md](SECURITY.md) · [CONTRIBUTING.md](CONTRIBUTING.md)
