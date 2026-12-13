# Server patching and software inventory (0.31.0)

Live drill on the lab TEST server (MMIT 0.31.0) with three lab servers: an Ubuntu 24.04 host, a Fedora 45 host and a Windows Server 2025 host. Lab labels are generic; no addresses, secrets or customer data.

## Setup
- MMIT upgraded 0.30.0 -> 0.31.0 with the usual named pre-deploy backups (DB + app) and the upgrade script's own backup. Service runs as the non-root `mmit` user.
- Linux agent 2.1.0 -> 2.2.0 on the Ubuntu and Fedora hosts by re-running the installer (idempotent; enrolled key kept; previous script kept as `mmit_agent.py.bak-2.1.0-w12`). Patch helper **not** installed (MMIT_ENABLE_PATCHING left off), so the hosts stay read-only.
- Windows agent 2.2.0 -> 2.3.0 on the Windows host over WinRM-HTTPS (previous script kept as `mmit-agent.ps1.bak-2.2.0-w12`); the patching opt-in file is absent.

## Steps and results
| Step | Result |
|---|---|
| First check-in after the upgrade | Each agent sent an inventory without being asked (startup). MMIT stored OS details and software into the CMDB within 30 s. |
| Ubuntu host inventory | Ubuntu 24.04.5 LTS, kernel 6.8.0-155, **808 packages**, **1 pending update** (regular, tmux), 0 security, no reboot required. |
| Fedora host inventory | Fedora Linux 45 (Server Edition), kernel 7.3.8-300.fc45, **701 packages**, **0 pending**, no reboot required (dnf ran under the agent's sandbox thanks to the new StateDirectory/CacheDirectory). |
| Windows host inventory | Windows Server 2025 Datacenter Evaluation 10.0.26100, **11 installed programs** (registry 64/32-bit), **1 pending update** (regular) from the Windows Update searcher, no reboot pending. |
| /software | 2,350 install rows / 1,818 software titles across the agent and earlier scan inventories; a name search for "openssl" returned 9 rows on 3 servers; CSV export follows the filters. |
| /patching | 5 agent servers, 3 checked, **100% compliant** (0 pending security updates), 2 pending regular updates, 0 reboot required. Patch Compliance CSV lists every server. |
| Dry-run via the outbound-443 job queue | Jobs queued for the Ubuntu and Fedora hosts were picked up on the next check-in (2-5 s) and returned **Done, exit 0** with the full simulate output: Ubuntu "1 package(s) would be upgraded, 0 security: tmux 3.4-1build1 -> 3.4-1ubuntu0.3" plus the apt-get -s output; Fedora "0 package(s) would be upgraded". Nothing was installed. |
| Safety checks | 0 patch_apply jobs, 0 patch groups with an automatic schedule, certmon schedule off, 0 enabled scan schedules, 0 tracebacks in the journal, unauthenticated /software, /patching and both CSVs redirect to login (303). |

## Not done on purpose
- No patch run (patch_apply) and no reboot on any lab server; the patch helper is opt-in per host and was not installed.
- Network-device patching is covered separately (Network patching, tests/test_network_patching.py); no firmware was pushed to any device.

## Lessons
- dnf5 needs a writable HOME/cache under systemd ProtectSystem=strict; the agent unit now has StateDirectory/CacheDirectory and the agent points HOME/XDG_CACHE_HOME there.
- Jinja resolves `s.items` to the dict method, so the menu list key is `links`.
