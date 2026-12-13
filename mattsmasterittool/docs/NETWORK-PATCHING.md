# Network patching (/netpatch)

Network patching is the part of MMIT that keeps firewalls, switches, routers and load balancers on the firmware you intend them to run.
It is reached from **Operations > Network patching** (`/netpatch`). This page describes what it covers, what MMIT can and cannot do for
each vendor, how the two live upgrade engines (Palo Alto and FortiGate) behave, and how to verify them against a lab device before a
release.

## Overview

| Capability | What it does |
| --- | --- |
| Baselines | Per vendor (and optionally per model) minimum version and advisory notes. |
| Change requests | A plan can draft an ITIL change request and links to an existing one; an approved change is required before the plan can be approved. |
| CMDB compliance | Compares each network device's version in the CMDB with its baseline: Behind Baseline, Compliant, No Baseline, Unknown Version, Update Available. |
| Customer Reports | The customer report (`/reports/customer`) has a **Network firmware & patching** section (compliance counts, percentage against baselines, upgrade plan totals, Panorama guardrail blocks, an alphabetical per-vendor breakdown, the device table and the plan table) and matching XLSX sheets. |
| Evidence Packages | The signed audit evidence package (`/evidence-package`) adds `network/network_patching_compliance.csv` and `network/network_upgrade_plans.csv`, listed in `manifest.json` and hashed and signed like every other file. No credentials and no other customer's data are included. |
| Rollout rings | Patch groups with a maintenance window and a ring: Lab, Non-Prod, Prod-Secondary, Prod-Primary (rollout order, not alphabetical on purpose). |
| Runbooks | Every plan produces a runbook (page and `.txt`) with pre-flight CLI, the vendor-specific upgrade sequence, post-flight verification, rollback commands and vendor limitations. |
| Upgrade plans | Approval-gated plans (planned, approved, in progress, completed, rolled back, blocked) with pre-flight and post-flight checklists and an audit trail. |

Guardrail for every vendor: a Panorama-managed Palo Alto firewall is never planned above the PAN-OS version of its Panorama.

## Supported vendors

Alphabetical. "Live" means MMIT can run the upgrade itself over the vendor API; everything else is compliance tracking plus a runbook
that an engineer follows. The same table is shown on the **Overview** tab.

| Vendor | Execution | Limitations |
| --- | --- | --- |
| Arista | Runbook + compliance | No automated upgrade; vEOS / cEOS lab images and EOS licensing limit live testing. |
| Aruba | Runbook + compliance | No automated upgrade; AOS-CX simulator only (no live lab hardware). |
| Check Point | Runbook + compliance | No automated upgrade; Gaia / CPUSE needs a licensed management server (trial limits). |
| Cisco ASA | Runbook + compliance | No automated upgrade; ASAv licensing / throughput limits. |
| Cisco FTD | Runbook + compliance | No automated upgrade; FMC / FDM evaluation licenses limit upgrade packages. |
| Cisco IOS-XE | Runbook + compliance | No automated upgrade; images need a Cisco software entitlement. |
| F5 BIG-IP | Runbook + compliance | No automated upgrade; BIG-IP VE trial / lab licenses limit ISO access. |
| FortiGate | Live REST API pre-flight + gated upgrade / downgrade + runbook | Read-only pre-flight (status, firmware, HA sync, resources, hashed config backup); typed UPGRADE / DOWNGRADE; FortiGuard images need FortiCare support (VM trial cannot upgrade). |
| Juniper Junos | Runbook + compliance | No automated upgrade; vSRX / vMX evaluation licenses limit images. |
| MikroTik | Runbook + compliance | No automated upgrade; CHR free license is speed-limited. |
| Palo Alto PAN-OS | Live XML API execution + runbook | Standalone: its own API. Panorama-managed: only through its Panorama (Panorama first). |
| Palo Alto Panorama | Live XML API execution + runbook | Dry-run pre-flight, hop planner, gated upgrade / downgrade on its own API; never below a managed firewall. |
| pfSense | Runbook + compliance | No automated upgrade; upgrades run from the console / GUI. |
| Ubiquiti | Simulated / runbook only | MMIT never connects to UniFi / Ubiquiti gear to upgrade it; tracking and runbook only. |
| VyOS | Runbook + compliance | No automated upgrade; rolling-release images (LTS needs a subscription). |

## Palo Alto Networks

Implemented in `app/p4/panos_upgrade.py`. Versions are compared as tuples, never as strings (11.1.6-h32 is newer than 11.1.6-h7, which is
newer than 11.1.6; 11.1.10 is newer than 11.1.6).

| Management mode | How MMIT reaches the device |
| --- | --- |
| Panorama | Its own XML API. A downgrade below the version of any managed firewall is refused (downgrade the firewalls first). |
| Panorama-managed firewall | Only through its Panorama: reads use `target=<serial>`, and download, upload-install and reboot use Panorama software deployment (batch). The firewall's own API is never contacted; a direct attempt is refused as `direct_blocked`. |
| Standalone (solo) firewall | Its own XML API. |

Rules the engine applies:

- **Panorama-first guardrail.** The managing Panorama must already run a version equal to or higher than the target, checked against the CMDB and
  again live during the pre-flight and just before the run.
- **Base image (.0) download.** Moving to another feature release downloads that release's base image (`x.y.0`) first; it does not have to be installed.
- **Multi-hop.** A jump across several feature releases steps through every intermediate release (for example 10.2 to 11.0 to 11.1 to 11.2), each with a
  stepping-stone install and a reboot, using the releases the device itself offers when it lists them.
- **HA passive-first.** For a high-availability pair, upgrade the passive peer first, fail over, then upgrade the former active peer. The pre-flight reports
  the local and peer state.
- **Downgrade and rollback.** Downgrades inside a feature release are a normal download, install and reboot. Across feature releases the engine steps down
  one release at a time and warns that settings added in the newer release can be lost; restore the configuration saved for the target release if needed.
  Rollback after a failed or unwanted upgrade is the same engine with a lower target, confirmed by typing `DOWNGRADE`.
- **Advisories.** Install Dynamic Updates (content) first, disk-space check, Panorama first then Log Collectors then firewalls, and the Panorama 12.1.2+ system-disk
  requirement.

Execution is read-only until every gate has passed (see [Safety model](#safety-model)). Steps are recorded in the order preflight, download base,
download target, install, reboot, verify online and completed or failed; job ids are polled to completion, recovery is verified by the reported `sw-version`, and the
CMDB version is updated only after a verified finish. The API key comes from the device's encrypted API credential and travels only in the `X-PAN-KEY` header.

## Fortinet FortiGate

Implemented in `app/p4/fortigate_upgrade.py` (FortiOS REST API). There are three real-world ways to upgrade a FortiGate. MMIT's page and runbook
describe all three; the live engine covers the second and third.

| Mode | When it applies | What to do |
| --- | --- | --- |
| FortiManager-managed | The FortiGate is managed by FortiManager. | Upgrade FortiManager (and FortiAnalyzer) first, then push the firmware from FortiManager. MMIT tracks compliance and provides the runbook. |
| Offline / air-gapped / unlicensed | No FortiCare support, no FortiGuard access, or no internet. | Download the `.out` image from the Fortinet support site, run the pre-flight with **Image source = Upload a firmware file**, upload the image, reboot and let MMIT verify recovery. |
| Standalone, licensed (FortiGuard) | A licensed FortiGate that can reach FortiGuard. | Same mechanism as the built-in upgrade button: MMIT reads the offered images, follows the recommended path through every required intermediate OS version, and loads each hop. |

Behaviour of the live engine:

- **Authentication.** The REST API token is sent only in the `Authorization: Bearer` header, never as an `access_token` query parameter, and is never logged,
  audited, stored in a plan or shown. TLS verification is on; a self-signed lab certificate is an explicit opt-in.
- **Unlicensed FortiGate.** When the FortiGuard firmware list is empty, or the query is refused with HTTP 403, the pre-flight does not crash. It shows a warning that
  FortiGuard downloads will fail and points to the local upload source.
- **HA sync check.** Mode (standalone, active-passive, active-active), members and configuration checksums are read. A cluster that is out of sync is a blocker, and
  the check is repeated live just before the image is loaded.
- **Hashed config backup evidence.** A full configuration backup (`scope=global`) is downloaded before any image is loaded. Only its SHA-256, size and timestamp are
  recorded; the raw configuration is never stored.
- **Upgrade path.** A jump that skips feature trains (7.0 to 7.4) is blocked unless FortiGuard offers an image in every intermediate train (then MMIT steps
  through them) or the operator explicitly acknowledges a direct jump. Downgrades are a direct image load with a configuration-syntax-loss warning.
- **Execution.** Typed `UPGRADE` or `DOWNGRADE`, an image load through the monitor API, status polling until the device returns on the expected version, and a CMDB
  update after verification.

## Safety model

Live execution on any vendor is refused unless all of these hold:

1. The plan is approved (and its linked change is approved, when there is one).
2. The Panorama guardrail passes.
3. Every pre-flight checklist item is ticked.
4. A passing read-only pre-flight exists for the same target.
5. The operator typed `UPGRADE` or `DOWNGRADE` to match the computed direction.
6. The request carries a valid CSRF token, comes from a Network or admin user, and is within the organization's write scope.

MMIT never runs a live upgrade on its own. Ubiquiti and every runbook-only vendor are never contacted.

## Pre-release lab live-verification workflow

Before a change to the upgrade engines is released, run it against a real lab device. `scripts/netpatch_live_verify.py` is a standalone command-line harness that
imports MMIT's real `app.p4.panos_upgrade` and `app.p4.fortigate_upgrade` modules and calls the same functions the web application calls: the clients,
the pre-flight, the execute gates, the background runner, the recovery polling and the version verification. It creates a private throw-away MMIT database in a
temporary directory (an asset, an encrypted credential and a plan), uses it for the run and deletes it on exit; it never reads or writes a production database.

Rules of the workflow:

1. Use a lab device only. Power on lab virtual machines first and confirm they answer on their API before you start.
2. Put the secret in an environment variable, not on the command line. The script never prints it or saves it, and redacts it from its output, errors and report.
3. Start with the read-only pre-flight. The round trip is a separate, explicit step.
4. Keep the Panorama rule: the Panorama must run an equal or higher PAN-OS version than the firewall; the harness checks this the same way MMIT does.
5. Keep customer data out of the lab, the report and git.

### Options

| Option | Meaning |
| --- | --- |
| `--api-key-env ENV_VAR` | Environment variable that holds the API key or token. Default `MMIT_VERIFY_TOKEN` (`MMIT_VERIFY_PANO_KEY` for `panos-panorama`). |
| `--confirm-live-lab` | Required for `--mode roundtrip`. Without it the script refuses before sending any request. |
| `--firmware-file PATH` | FortiGate with `--source upload`: the `.out` image for the target (not sent during a pre-flight). |
| `--host HOST[:PORT]` | Device address. For `panos-panorama` it is optional and the firewall itself is never contacted. |
| `--insecure` | Accept a self-signed lab certificate. TLS verification is on by default. |
| `--json-out PATH` | Write a redacted JSON report (file mode 0600, serial numbers masked to the last four characters). |
| `--max-polls N` | Override the job and reboot-recovery poll limit (tests use a small number). |
| `--mode {preflight,roundtrip}` | `preflight` (default) is strictly read-only. `roundtrip` upgrades, verifies, downgrades and verifies. |
| `--panorama-host HOST[:PORT]` | `panos-panorama`: the managing Panorama. |
| `--poll-seconds SECONDS` | Override the job and reboot-recovery poll interval (tests use 0). |
| `--rollback-firmware-file PATH` | FortiGate round trip with `--source upload`: the image for the starting version. |
| `--scheme {https,http}` | Default `https`. `http` is accepted only for a loopback fake server (tests) and is refused for any other host. |
| `--source {fortiguard,upload}` | FortiGate image source (default `fortiguard`). |
| `--target VERSION` | Target version. Required for `roundtrip`; optional for `preflight` (adds the upgrade-path and image-availability check). |
| `--target-serial SERIAL` | `panos-panorama`: serial number of the managed firewall. |
| `--vdom VDOM` | FortiGate VDOM (default `root`). |
| `--vendor {fortigate,panos-panorama,panos-solo}` | Device family. |

Exit codes: `0` pass (warnings allowed), `1` verification failed (device untouched or restored), `2` usage error or refused, `3` round trip ended with the device
not on its starting version (manual restore required).

### Examples (documentation addresses only)

Read-only pre-flight of a standalone PAN-OS firewall, including the upgrade path to a target:

```bash
read -rs MMIT_VERIFY_TOKEN && export MMIT_VERIFY_TOKEN
python3 scripts/netpatch_live_verify.py --vendor panos-solo --host 198.51.100.10 --insecure --target 11.1.6
```

Read-only pre-flight of a Panorama-managed firewall (all calls go to the Panorama):

```bash
read -rs MMIT_VERIFY_PANO_KEY && export MMIT_VERIFY_PANO_KEY
python3 scripts/netpatch_live_verify.py --vendor panos-panorama --panorama-host 198.51.100.20 \
  --target-serial 000000000030 --insecure --target 11.1.6
```

Unlicensed FortiGate: the FortiGuard pre-flight warns, and the upload source passes:

```bash
read -rs MMIT_VERIFY_TOKEN && export MMIT_VERIFY_TOKEN
python3 scripts/netpatch_live_verify.py --vendor fortigate --host 198.51.100.30 --insecure
python3 scripts/netpatch_live_verify.py --vendor fortigate --host 198.51.100.30 --insecure \
  --source upload --firmware-file ./target-image.out --target 7.2.10
```

Round trip (upgrade, verify, restore the recorded starting version, verify), with a redacted report:

```bash
python3 scripts/netpatch_live_verify.py --vendor fortigate --host 198.51.100.30 --insecure \
  --mode roundtrip --confirm-live-lab --target 7.4.5 --json-out ./roundtrip-report.json
```

During a round trip the script records the starting version, runs the pre-flight, performs the move to `--target` through MMIT's runner, checks that the device
reports `--target`, then runs a second plan back to the recorded starting version and checks that the device reports it. If the first move fails and the device is
no longer on its starting version, the restore is still attempted. Every step is printed with secrets redacted.

### Automated check

`tests/test_netpatch_live_verify.py` runs the whole command line end to end against local fake PAN-OS and FortiOS servers on `127.0.0.1` (FortiGate licensed and
unlicensed, solo PAN-OS, Panorama-managed PAN-OS, refusals and secret redaction). The `--scheme http` option exists only for that purpose and is refused for any
non-loopback host.

### What a lab run can and cannot prove

- It proves that MMIT's real client, pre-flight, gating, runner and verification logic works against a device that speaks the vendor API.
- It does not replace the vendor's own release notes, a maintenance window or a configuration backup of your own.
- A FortiGate VM without a FortiCare entitlement cannot download images from FortiGuard; use the upload source or a licensed unit.
