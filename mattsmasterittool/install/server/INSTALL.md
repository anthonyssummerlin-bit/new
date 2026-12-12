
## Legal notice before install (freeware / AS IS) — DRAFT

`install.sh` shows `install/LEGAL_NOTICE.txt` and requires you to type **ACCEPT**, or set
`MMIT_ACCEPT_LICENSE=yes` for non-interactive installs. Without acceptance the installer
exits cleanly before changing the system. Acceptance is recorded in
`/opt/mmit/data/license_accepted.txt` (time + notice version).

The notice covers Matt (the developer), contributors, and third-party tools/services used
to build, host, or distribute MMIT (including GitHub and AI assistants such as Grok).
**Draft — pending attorney review.**




**Finance tenant unlock (PR #12).** `/finance` is tenant-usable: contracts and budgets carry org_id; aggregates use scoped cloud costs and assets; unassigned circuits (no asset) are omitted from tenant Network totals. `/sam` redirects to `/licenses`.

**Customer setup (PR #13):** `/setup/customer` and `/setup/assign` are global-admin only. Legacy NULL-org rows stay unassigned until an admin dry-runs and confirms; nothing is auto-mapped on install.

**POA&M tracker:** `/poam` is tenant-scoped. Bundled DoW template at `app/p4/data/poam_template.xlsx`. No sample POA&M rows are created on install.

**STIG review carry-forward (PR #15):** Additive schema (`fw_controls.check_digest`, `stig_reviews`) created on first use — no manual migrate. Reviews carry forward across STIG revisions when Rule Version and check-content digest match (STIG Manager-style Python reimplementation). CKL/CKLB import also writes modern checklist/reviews; tenants must pre-create assets (no auto-create of foreign hosts).
**FortiGate retrieve (PR #16):** API 403 surfaces access-profile / Trusted Hosts guidance only (MMIT never changes the firewall). Analyzer resolves VIP/SSL-VPN/geography address objects; version falls back when config header is blank.
**POA&M reopen + closed-drift retention (PR #17):** Completed POA&M items can be reopened with history. Config retention protects closed-drift-referenced versions by default (`cfg_targets.protect_closed_drift`, default 1); additive column on migrate.
**Vendor lifecycle (PR #18):** Additive tables `asset_lifecycle` / `lifecycle_previews` / `lifecycle_flags` / `lifecycle_settings`. Curated hardware JSON at `app/p4/data/lifecycle_hw.json`. Cisco EoX off by default; never mint credentials. Lookups preview before accept.

**Guided UX polish (PR #19):** Template-only empty-state recovery cards on main list pages; no schema change.


Lifecycle: curated multi-vendor EOL tables ship under `app/p4/data/lifecycle_hw.json`; use asset **Look up lifecycle** or bulk select on CMDB. Preview/accept only — never auto-overwrite. Cisco EoX stays off until you add your own API credentials.

**Nightly vulnerability scan opt-in (PR #53):** The builtin daily vuln policy is seeded disabled (`next_run` empty). Existing installs run a one-time settings-flagged migration that disables that policy only when it is still `builtin=1`, `who=system`, and schedule daily. Weekly discovery (Sunday 02:00) and weekly compliance+certs (Saturday 03:00) are unchanged. Enable the nightly scan from **Scans** if you want it. Applies to both `install/server` and `install/container` paths.

## Tested platforms

Live-tested (alphabetical): Fedora 45, Rocky Linux 9.9 and 10.3 (SELinux enforcing, firewalld on; native `install.sh`, rootless Podman container and the Linux agent), Ubuntu 24.04 and Windows Server 2025. See the [README](../../README.md#tested-platforms) for the full table. On RHEL / Rocky / Alma 9 the installer adds python3.12 because the system Python is 3.9, and it stops with the last service log lines if MMIT does not answer HTTP 200.

## Security hardening (before public exposure)

See also root [`SECURITY.md`](../../SECURITY.md) for vulnerability reporting.

1. **First admin** — Fresh installs no longer ship a default password. After install, open the UI and complete **/setup/first-admin**. Sample data is **off** by default. To try MMIT with sample data, install with `MMIT_SEED_DEMO=1`: it writes `data/initial_admin_password.txt` (mode 600) with a separate random password for each seeded account (admin and the `*.demo` users). Change them, then delete the file; wipe the sample data from the dashboard when done.
2. **TLS** — Terminate TLS at nginx (or another reverse proxy). Set `MMIT_COOKIE_HTTPS=1` (or `MMIT_TLS=1`) in the service environment so the session cookie gets the `Secure` flag. HSTS is emitted when the app sees HTTPS / `X-Forwarded-Proto: https`.
3. **Forwarded headers** — Ensure the proxy sets `X-Forwarded-Proto` and that only trusted proxies can reach the app on the backend port.
4. **File permissions** — `data/session_secret` and `data/secrets.key` must stay mode `0600` and owned by the MMIT service user. Hardening chmod's them on start; it does **not** rotate keys or invalidate sessions.
5. **Idle timeout** — Default session idle is 2 hours (`MMIT_SESSION_IDLE_SECS`). Absolute cookie max-age remains 8 hours.
6. **Uploads** — Default max upload is 32 MiB (`MMIT_MAX_UPLOAD_BYTES`). Prefer authenticated admin-only import paths.
7. **MFA** — Local accounts can opt in to TOTP under Settings → MFA. Per-tenant `require_mfa` defaults off and is not forced onto existing accounts.
8. **Dependencies** — Periodically run `pip-audit -r install/requirements.txt` in a venv and apply safe upgrades; pin breaks go through a normal PR.
9. **Backups** — Use Settings → Backup & HA with a strong passphrase; treat backup blobs as containing server keys.
10. **Do not** commit `data/`, secrets, or `initial_admin_password.txt` to git.

