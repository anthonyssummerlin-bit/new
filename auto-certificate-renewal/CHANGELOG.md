# Changelog

All notable changes to Auto-Certificate-Renewal (ACR). The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and versions follow [Semantic Versioning](https://semver.org/). Pre-releases (`-beta.N`) can change behaviour between betas.
Database migrations are additive only: an upgrade never drops or rewrites data, and the previous version still opens a migrated DB.

## [Unreleased]

## [1.0.2] - 2026-12-12

### Changed
- Live-verified on Rocky Linux 9.9 (system Python 3.9: installer picks python3.12) and Rocky Linux 10.3 with SELinux enforcing: native install (systemd, non-root `acr`, HTTPS /healthz, 0 AVC denials) and rootless Podman (uid 10001, `:Z` volume, read-only rootfs, cap-drop ALL).
- **Kubernetes TLS Secret adapter is now live-verified** (single-node k3s v1.37.3+k3s1 on Fedora 45, 2026-12-12, 31/31 live checks in one clean run). Not exercised: managed Kubernetes (EKS/AKS/GKE), ingress-nginx/Gateway API reload, cert-manager coexistence, multi-node, NetworkPolicy.

### Fixed
- Linux installer: `--uninstall --purge` now also removes the `acr` system user it created (it was left behind; found live on Rocky Linux 9.9 / 10.3, 2026-12-12).
- Kubernetes adapter: `ca_pem` now verifies the API server certificate; updates keep the Secret's labels, annotations, ownerReferences and finalizers; `bound_ok` reads the Secret back when no `tls_port` is set; first-create rollback deletes only a Secret ACR created and unchanged; manual rollback without run state raises instead of doing nothing. The RBAC example allows delete on the named Secret.

## [1.0.1] - 2026-12-07

### Fixed
- **GUI Install helper health URL on HTTPS servers.** `systemctl show` prints one `EnvironmentFiles=` line per file, and the
  helper kept only the last one (`build.env`), so it missed `ACR_TLS_CERT` in `acr.env` and saved `HEALTH_URL=http://...`.
  On a server that serves HTTPS the health check then failed, and a successful GUI install was reported as
  "rollback incomplete" after rolling back to the previous version. All `EnvironmentFiles=` lines are now read.
  Found on Fedora 45 (systemd 262). Existing installs: run `sudo acr update --enable-gui-install` again to refresh the saved URL.

### Added
- The Linux installer says when firewalld (RHEL / Fedora / Rocky) or ufw is active and blocks the web port, and prints the
  command to open it. It does not change the firewall itself.
- Fedora 45 is listed as live-tested (signed RPM, GUI update, uninstall/reinstall, Podman container).
- **Let's Encrypt max-encryption live run (2026-12-07).** Staging and production DNS-01 through Route 53 and Cloudflare issued every key type Let's Encrypt allows (RSA-2048/3072/4096, ECDSA P-256/P-384) plus the `shortlived` profile (160 hours, no Subject CN). Let's Encrypt refused ECDSA P-521. Production P-384 was deployed to throwaway non-management slots, including a FIPS-CC PA-VM 12.1.9 and a FIPS-CC FortiGate 61E; TLS was checked from the operator PC on nginx, Apache, HAProxy and IIS. See [TESTING-STATUS.md](docs/TESTING-STATUS.md#lets-encrypt-max-encryption-run-2026-12-07).

### Changed
- Vulnerability reports go in a regular public issue on the network-tools repository, titled with a tool prefix
  such as `[ACR] ...`. Do not post exploit code, secrets or step-by-step reproduction in the issue; a maintainer
  will follow up privately. See [SECURITY.md](SECURITY.md). Apache-2.0 remains the license.

## [1.0.0] - 2026-12-07

First stable 1.0 release. No database schema changes since 1.0.0-rc.4. This release also includes everything from
1.0.0-rc.1 through 1.0.0-rc.4 (bulk key export, the GUI install helper, web-certificate self-management, static
cache-bust, HAProxy and Tomcat, and the rest of those entries).

### Added
- **Users & access can edit, reset, disable and delete users.** Admins can change a user's role and
  teams, reset their password (12+ characters, PBKDF2), disable or enable them, and delete them
  after a confirmation. The Users page warns when role-based access is off (list users cannot log
  in until it is turned on; only the built-in admin works) and notes that admins do not need a team.
  You cannot remove or demote the last enabled admin while role-based access is on unless the
  built-in `ACR_ADMIN_USER` file login still works. Anyone with a user-list account can change their
  own password from **Account** (your name in the header). CLI: `acr set-user`, `acr passwd`,
  `acr delete-user --yes`. Audit: `user.update`, `user.password_reset`, `user.password_change`,
  `user.delete`. See [docs/RBAC.md](docs/RBAC.md).
- The About **Supported devices** table lists every adapter except the simulated test device, sorted
  alphabetically by name. Type pickers use the same order. Adding a device type updates About in the
  same change (the page reads the adapter registry).

### Changed
- **Cloudflare DNS-01 is live-verified.** On 2026-12-06 a production Let's Encrypt certificate (ECDSA P-256)
  was issued through a scoped Cloudflare API token and installed on a lab Palo Alto PA-VM running PAN-OS 12.1
  in FIPS-CC mode. The temporary `_acme-challenge` TXT records were removed afterwards; no CAA or other
  records were added. The in-app Cloudflare guide and [GUI-GUIDE.md](docs/GUI-GUIDE.md) now describe the
  current token flow: Create Custom Token, Start with a Zone policy, DNS Edit plus Zone Read on one zone,
  and a short expiry for tests. See [TESTING-STATUS.md](docs/TESTING-STATUS.md).
- **Unattended renewal soak passed.** 24 hours (2026-12-06 03:08 to 2026-12-07 03:08 America/Chicago) on
  ACR 1.0.0-rc.1: 12 targets, 56–57 deploy+verify cycles each, 621 issue checks ok, 0 failed, 0 expired
  deployed certificates. Planned interruptions (a code swap to the published rc.1, a service restart, and
  a `kill -9`) were recovered by systemd. Details:
  [TESTING-STATUS.md](docs/TESTING-STATUS.md#unattended-renewal-soak).

## [1.0.0-rc.4] - 2026-12-06

Fourth release candidate for 1.0. No database schema changes.

### Added
- **ACR can manage its own web certificate (admins only).** New **Settings › Web certificate** page: shows subject, names,
  issuer, key type, expiry, fingerprint and policy/FIPS warnings, then a guided flow (internal, internet-facing, or both)
  that suggests the matching source and names. Issue from any connected source (public CAs are stopped for internal names and
  IPs), or under **Advanced** import PEM/PFX with chain, make a CSR for an outside CA and upload the signed certificate, or
  regenerate self-signed. Key types RSA 2048/3072/4096 and P-256/P-384 (default P-384). IP addresses are supported as names.
- **Safe swap, no root, no restart.** Validate (key match, chain, dates, usage, policy), keep the previous pair as `.bak`, write
  atomically with mode 0600, switch the running server to the new certificate in place, verify by connecting to its own
  HTTPS port, and roll back automatically on any failure (also at start-up if the pair is damaged). One-click manual rollback.
- **Opt-in automatic renewal.** The web certificate becomes a managed certificate (`acr-web-ui`) with a built-in `acr-self`
  target, so the scheduler renews it and it appears in reports, monitoring and alerts. Installing a certificate by hand turns it off.
- **Home banner** "Replace the setup certificate" while the install-time self-signed certificate is in use and a certificate
  source or DNS account is connected (admins only, dismissible).
- **CLI**: `acr web-cert show|issue|import|csr|selfsign|rollback|auto-renew`.
- Containers behind a reverse proxy (no TLS files set) and `ACR_WEB_CERT_MANAGE=off` show guidance instead. See
  [docs/WEB-CERTIFICATE.md](docs/WEB-CERTIFICATE.md).

### Fixed
- After an upgrade or rollback the web UI no longer keeps a previous version's CSS or JS: every
  `/static/` link in the page includes `?v=<version>-<git sha>`, versioned responses are cached
  long-term, and unversioned ones are revalidated (`Cache-Control: no-cache, must-revalidate` with
  an ETag). A hard refresh is no longer needed when the HTML and assets change together.

## [1.0.0-rc.3] - 2026-12-06

Third release candidate for 1.0. No database schema changes.

### Added
- **Install button on About & updates (Linux, opt-in).** After **Download and verify**, admins tick an acknowledgement
  (restart with brief downtime, backup first, migrations, automatic rollback on a failed health check). Then they choose
  **Install now** or **Install at** a date and time in the server's time zone. A scheduled install can be cancelled until it
  starts, and only one can be pending. The last result is shown after the restart. Request, schedule, cancel, start,
  success, failure and rollback are all written to the audit log.
- **Root-owned install helper** (`app/install_helper.py`; systemd `.path` + `.service`, plus a `.timer` only while an install is
  scheduled). It ships with DEB, RPM and source installs and stays off until `sudo acr update --enable-gui-install`
  (`--disable-gui-install`, `--gui-install-status`). The web app stays non-root and can only write a strict
  `{"version", "at"}` request. The helper re-verifies the Ed25519-signed `SHA256SUMS` and the package hashes from its own
  root-only copy, refuses downgrades and unsigned or tampered packages, ignores symlinks, and runs the normal `acr update`
  path (backup, install, migrate, health check, rollback). Also supports a source checkout run by its own systemd unit:
  writes into the service user's files run as that user, and the helper code comes from the signed release.
- **Download and verify** also keeps a verified copy of the installed version (`gui-<v>/rollback/`) for code rollback.

### Notes
- Windows MSI keeps the elevated `acr update` (the MSI upgrade replaces the runtime the helper would run from). Containers keep
  the pull-and-recreate steps. See [docs/UPDATING.md](docs/UPDATING.md#gui-install-button-linux-opt-in).
- Updates are still only user-clicked: no background or scheduled update checks.

## [1.0.0-rc.2] - 2026-12-06

Second release candidate for 1.0. Additive database changes only: new `dns_accounts` table and new columns
`devices.customer`, `devices.device_type`, `certificates.customer`, `issuers.enabled` (existing rows become
customer `Default`, enabled). The previous version still opens a migrated DB.

### Changed
- **HAProxy (Linux, SSH)** is now live-verified (HAProxy 2.8.30, lab traffic test server). RSA-2048 (flagged
  key exception), RSA-3072, ECDSA P-256 and P-384 all served; graceful reload after `haproxy -c`. Runtime API
  and crt-list/SNI were not exercised. See [TESTING-STATUS.md](docs/TESTING-STATUS.md) and
  [VENDOR-API-SETUP.md](docs/VENDOR-API-SETUP.md).
- **Tomcat / Java PKCS#12 keystore (SSH)** is now live-verified (Tomcat 10.1.62, OpenJDK 21, lab traffic test
  server). RSA-3072, ECDSA P-384 and P-521 all served; P-521 works in Java/Tomcat but is still a bad choice
  for browser-facing connectors (Chrome/Edge). See [TESTING-STATUS.md](docs/TESTING-STATUS.md) and
  [VENDOR-API-SETUP.md](docs/VENDOR-API-SETUP.md).

### Fixed
- HAProxy inventory used to return an empty list: it inherited `SshFiles.inventory()`, which only reads
  `cert_path` / `fullchain_path`, not `settings.pem_path`. It now reads the combined PEM and reports the leaf.
- Tomcat deploy no longer fails the post-install read-back: `installed_ok` used to return `None`, which the
  service treated as a mismatch before bind. It now reads the staged PKCS#12 (sudo base64) and compares the
  leaf SHA-256. `settings.alias` (default `acr`) is actually written into the keystore, and `settings.file_owner`
  is passed to `install -o/-g` so Tomcat (which does not start as root) can read the mode-600 keystore after
  restart. `bound_ok` treats a connection error during restart as "not yet" (retried), honors `verify_port`,
  and the management check uses SSH port 22 for `tomcat` and `haproxy` instead of 443.

### Added
- **Optional integrations** (all off by default; admin page **Settings > Integrations**, CLI `acr smtp|report|monitor|revcheck`;
  see [docs/integrations/](docs/integrations/README.md)):
  - **SMTP and email reports**: STARTTLS / implicit TLS / none (warned; no login without TLS), write-only password encrypted with the vault key,
    test email, on-demand and scheduled (daily/weekly, off by default) certificate reports filtered by expiry window, customer, device type, manufacturer,
    issuer, FIPS and revocation result; HTML + text body with CSV and Excel attachments (formula-injection guarded). Failures are logged, audited and shown as the last send status.
  - **Monitoring API** (read-only, off by default): scoped (`read:certs`, `read:metrics`), hashed, expiring, revocable, rate-limited and audited tokens shown once;
    `/api/v1/monitor/{summary,certs,health,cmdb}` and Prometheus/OpenMetrics `/metrics` (token or optional IP allowlist). Guides for SolarWinds, ScienceLogic, Prometheus/Grafana and ServiceNow
    (built from public vendor documentation, not tested against those products) and an example Prometheus alert file.
  - **Central revocation checking**: ACR checks each managed certificate (and optionally the certificate a device serves) with OCSP (nonce, signature, time validation, delegated responders),
    falling back to CRLs (nextUpdate-aware cache, delta CRLs), with optional proxy and per-issuer responder overrides. Results (good / revoked with reason and time / unknown / error)
    appear on the certificate page, in email reports, the monitoring API, the CMDB export and `acr_cert_revoked` metrics, and are audited. Optional alert email and optional
    auto-renew-and-redeploy on revocation (both off by default). Live-tested against DigiCert and Sectigo OCSP, Let's Encrypt production and staging CRLs, Google Trust Services and the lab AD CS CRL + delta CRL.
- **Export all keys** (`acr export-all`, GUI **Export all keys**, `POST /api/export-all`): one encrypted archive with a
  PFX (PBES2 SHA-256 / AES-256-CBC, 100k rounds), the certificate and the chain for every cert that has a stored key.
  Certificates with no key in ACR are skipped and listed. Two protection modes: a 12+ character password (scrypt +
  AES-256-GCM on the archive, on top of the PFX passwords), or encryption to an admin X25519 public key (the same
  envelope as `acr backup`). Decrypt offline with `acr export-decrypt` (password on stdin, or `--key priv.pem`).
  Same `export_key` / `key_export=deny` / FIPS-strict rules as a single-cert export; audited (who, when, count, mode,
  no secrets). Key material is never written unencrypted to disk.
- **Redesigned web app** for large teams and non-technical users ([docs/GUI-GUIDE.md](docs/GUI-GUIDE.md)):
  left menu, breadcrumbs, light/dark mode, phone layout, no external resources. **Home** has four clickable status
  boxes (Healthy / Expiring soon / Expired / Needs attention), next renewals, recent activity and a first-login
  getting-started checklist. **Devices** are organized as Customer › Device type › Manufacturer › Device, with a tree,
  "all of a type / manufacturer" chips and a filter bar (customer, type, manufacturer, status, crypto mode, expiring
  within N days, search) that lives in the URL (Copy link to this view).
- **Add a device** wizard (manufacturer cards, address, login with a link to the vendor API setup guide, **Test
  connection** that only reads the device, where the certificate goes, done) and **Add / update a certificate** wizard
  (devices, name, issuer, strength presets with options a device or issuer cannot use greyed out and the reason,
  schedule, confirm). Safe mode stays the default. The server enforces the same strength rules.
- **Expiring report** (`/reports/expiring`): next 7/30/60/90/custom days, every filter, CSV download (audited,
  spreadsheet formula injection guarded) and print / Save as PDF. JSON at `/api/reports/expiring`; hierarchy and
  filters at `/api/inventory`.
- **Customer** field on devices and certificates (defaults to `Default`, editable) and a **device type** derived from
  the adapter with a per-device override. No site names are hard-coded.
- **Crypto mode badge** (FIPS-CC / FIPS / Normal) on device lists and pages, detected by preflight (PAN-OS `show
  system info` operational mode, FortiOS `fips-cc` status) with a manual override, and a **FIPS devices only** filter.
  Each device page lists the import formats it takes in that mode, for example PAN-OS FIPS-CC: no PKCS#12, PEM +
  encrypted PKCS#8 only. Levels a FIPS device cannot use (ML-DSA) are refused.
- **Settings** (admins only): **Certificate sources** (Let's Encrypt staging/production, AD CS over WinRM, lab CA,
  Vault PKI, AWS Private CA, EJBCA, Keyfactor, DigiCert, Sectigo, Venafi) and **DNS & cloud accounts** (Route 53 with
  access keys or a role to assume, region, zone; Pebble test DNS). Guided forms with plain-language help and links to
  the setup guides. Secrets are write-only (shown only as "saved"), sealed in the vault, and audited by field name
  without values. **Test** button (ACME directory, AD CS ping, Route 53 list-records) with a friendly result.
  Sources can be turned off; a disabled source refuses new issuance. Environment variables stay the fallback and each
  value shows where it comes from (GUI / environment / default / not set).
- **No sideways scrolling** on wide tables at laptop widths (1280–1440 px): key columns plus a **Details** drawer per
  row, secondary info stacked under the name, long values truncated with a tooltip and a copy button, a **Columns**
  chooser per table that remembers its choice in the browser, and cards on phones.
- **Export every list to CSV and Excel (.xlsx)**: devices, certificates, targets, the expiring report and the audit
  log. Real Excel files (openpyxl) with a bold frozen header, autofilter, sensible widths and real date cells. Exports
  follow the current filters and the columns you chose, guard against spreadsheet formula injection (`= + - @`), never
  contain secret columns, and are audited (`list.export`, row and column counts). New dependency: `openpyxl`.
- **Device connection methods**: each device shows how ACR reaches it (API, SSH, WinRM) with **Required / Optional /
  One of** badges per manufacturer. Each method is saved and tested on its own from the device page (`Connection`
  card) and grouped the same way in the Add-a-device wizard. API sign-in types are shown (API key / token, username +
  password, OAuth client credentials). Secrets stay write-only; empty fields keep the saved value; audit records field
  names only.
- **Retrieve API token**: type a username and password once and ACR asks the device for a key. PAN-OS `type=keygen`
  (stored encrypted; verified against a PA-VM 12.1.9 FIPS-CC), FortiGate `execute api-user generate-key` over SSH
  (from Fortinet docs, not lab-tested; warns that it replaces the old key), F5 and FTD login tests (their tokens
  expire, so ACR keeps the account). The password is dropped unless you tick *keep*. In the wizard the key stays on the
  server behind a 15-minute, one-use handle. Other types say why there is no token and point to the guide.
- **Bring-your-own account guides** (collapsible, inside the forms) for every device type, certificate source and DNS
  provider: least-privilege steps, copyable policies/commands, sources, and whether each guide is lab-verified.
- **DNS providers**: Cloudflare (simulated; scoped API token), RFC 2136 / TSIG and acme-dns (untested), plus guide
  pages with a CNAME-delegation / copy-paste path for Azure DNS, Google Cloud DNS, DigitalOcean, GoDaddy, Namecheap,
  Akamai, NS1, Oracle and Hurricane Electric.
- **Settings › Domains & readiness**: checks that CAA lets the chosen CA issue (issue / issuewild, RFC 8659 tree
  climbing, read from the DNS account when the name is in its zone), that the registrar's NS match the provider, that
  a random `_acme-challenge` test TXT can be created, seen and deleted, and whether `_acme-challenge` is CNAME-delegated.
  **Add required records** shows the exact records, needs a second confirmation, only ever adds (never removes or
  replaces), and is audited (`dns.fix`); without a DNS account it shows copy-paste zone lines. Optional
  `ACR_DNS_DOH=https://dns.google/resolve` for networks that intercept port-53 DNS.
- Settings has a section bar (Certificate sources, DNS & cloud accounts, Domains & readiness, Integrations) that other
  modules extend with `web_settings.add_section()`. The integrations work (SMTP reports, monitoring API, central
  revocation checks) is merged and appears as the **Integrations** section.
- **Public vs internal names**: each certificate shows *Public name* or *Internal name* (single-label names, `.local`,
  `.corp`, `.internal`, `.home.arpa` and other non-public suffixes, private / loopback / link-local IPs). New **Name
  scope** filter on certificates and the expiring report, and a *Name scope* column in CSV / Excel. In the certificate
  wizard, public CAs (Let's Encrypt and other public ACME / commercial CAs) are greyed out with the reason when a name
  is internal, and the server refuses the combination too.
- `/api/certs` adds `customer` and `key_type`; `/api/devices` adds `customer`, `device_type`, `manufacturer` and
  `crypto_mode`. Existing fields are unchanged.

### Changed
- Database: new `dns_accounts` table; new columns `devices.customer`, `devices.device_type`,
  `certificates.customer`, `issuers.enabled` (additive; existing rows become customer `Default`, enabled).
- Route 53: `delete_values` reads the record's real TTL (Route 53 refuses a DELETE with a different TTL).
- Every earlier page is still available under **Advanced** in the left menu (Bindings, Schedules, Approvals, Users,
  Audit, Export all keys, API). RBAC, CSRF, audit and key-export rules are unchanged. Settings and Users only appear in
  the menu for roles that may use them.


## [1.0.0-rc.1] - 2026-12-06

First release candidate for 1.0. No database changes.

### Fixed
- `acr update` without a terminal (service, scheduled task, remote shell) no longer ends in a Python traceback at the
  confirmation prompt. It stops with "re-run with --yes" (exit 2) and changes nothing.

### Changed
- Encryption-level rules from a live `acr level-test` on F5, Cisco, pfSense, VyOS and MikroTik: Cisco IOS XE takes RSA
  only (it refuses ECDSA PKCS#12), BIG-IP refuses P-521, FTD / pfSense / VyOS / MikroTik take P-521, and ML-DSA is
  refused before any change on all six. `deploy` now stops with the reason instead of failing part way.
- README rewritten for first-time visitors: what ACR does, the CA/Browser Forum 200 → 100 → 47-day schedule (with
  sources), supported devices with tested / inferred labels, quick start, screenshots (synthetic data).
- TESTING-STATUS: 1.0 readiness audit (advertised vs proven), the level-test matrix and the unattended renewal soak.
  Windows packaging is tested on Windows Server 2025 (Windows 10/11 not tested).
- The MSI is Authenticode-timestamped, so its signature stays valid after the signing certificate expires.

### Added
- Lab CA (`localca`) `minutes` setting for short-lived test certificates, used by the unattended renewal soak.
- `SECURITY.md`: how to report a vulnerability.

## [0.3.0-beta.12] - 2026-12-06

- **Windows upgrade now restarts the server.** Re-running `install.ps1` (what `acr update` and the MSI upgrade steps do) left the old web server running, so the old version kept answering. It now stops the server (`-m app.main`, never the CLI that runs `acr update`) before replacing the code.

## [0.3.0-beta.11] - 2026-12-06

Found in the live update test on a fresh Windows Server:

- **Update check on a fresh Windows server.** Python could fail with `CERTIFICATE_VERIFY_FAILED` because Windows adds a public root to its certificate store only when its own TLS stack first meets it. On Windows the check now makes one HEAD request to the same host through PowerShell (Windows' own stack) and retries once; nothing extra is trusted. The error message now explains certificate failures and names `ACR_UPDATE_CAFILE` (extra trusted root, for example a TLS-inspecting proxy).
- **`install.ps1 -Python "C:\Program Files\Python312\python.exe"`** failed because the path was split at the space. Existing paths are used as given; launcher forms such as `py -3.12` still work.

## [0.3.0-beta.10] - 2026-12-06

Click-to-update: a **Check for updates** button that only runs when an admin clicks it.

### Added
- About page > **Updates** (admins, CSRF-protected): asks GitHub Releases for the newest `acr-v*` release, shows its
  release notes, and **Download and verify** saves the package for this install type in `<data>/updates/gui-<version>/`
  only if the Ed25519-signed `SHA256SUMS` verifies against the pinned key and the package matches it. Installing stays
  `acr update` (backup, migrate, health check, automatic rollback). Every click is in the audit log.
- MSI updates also check Authenticode on Windows: intact signature and the pinned ACR release certificate as signer.
- `acr update --pre` (pre-releases are opt-in; a beta install already sees betas), release notes in `acr update --check-only`,
  and a clear offline / air-gapped message with the **Get the latest version** link.
- `ACR_UPDATE_PROXY` for the check and downloads (otherwise `HTTPS_PROXY` / `NO_PROXY`), `ACR_UPDATE_DISABLED=true`.
- The release lookup, signature and checksum code is now the shared `app/toolupdate.py` module, identical in PAAT and the other app tools.

### Removed
- The optional daily "update available" notice (`ACR_UPDATE_CHECK`) and its background thread: no background checks at all.

## [0.3.0-beta.9] - 2026-12-06

Encryption levels: test and push certificates at every key strength, including post-quantum ML-DSA.

### Added
- **Encryption levels** (`app/levels.py`, [docs/ENCRYPTION-LEVELS.md](docs/ENCRYPTION-LEVELS.md)): `rsa2048`, `rsa3072`,
  `rsa3072-sha384`, `rsa4096`, `rsa4096-sha512`, `ec256` (default), `ec384`, `ec521`, `mldsa44`, `mldsa65`, `mldsa87`,
  each with key, size, hash, security bits, FIPS and CNSA flags. Key type fields now take a level id.
- `acr levels [--kind --version --fips --json]`: what each device kind can take, with the reason.
- Device level gate: `deploy` refuses a level the device cannot use **before any change** (for example ML-DSA on PAN-OS,
  P-521 on browser-facing GUIs warns). `"force_level": true` on the binding overrides; dry runs log `PLAN would refuse`.
- `opensslca` issuer: a tiered OpenSSL CA with one `openssl ca` section per level, local or on a Windows CA host over pinned
  WinRM HTTPS (CA keys never leave the host). Profile `ike` issues IKE certificates (serverAuth + clientAuth).
- `acr level-test`: issue one certificate per level and push it to several devices, then print a level x device matrix.
- `acr add-cert --key-exception` for the `rsa2048` baseline.
- ML-DSA keys and CSRs (needs `cryptography` 47+); PKCS#12 export refuses ML-DSA with a clear message.

### Fixed
- WinRM scripts with large data (an ML-DSA-87 CSR is ~10 KB) failed with "The filename or extension is too long";
  files are now uploaded in pieces that fit the command line.
- `openssl ca` over WinRM failed with an empty error because PowerShell 5.1 treated openssl's stderr progress as a
  terminating error; success is now judged by the output file and openssl's own message is returned on failure.
- PAN-OS `install_signed` (CSR made on the firewall, signed by the CA) only imported the leaf, so PAN-OS rejected it with
  "Certificate chain cannot be validated, required CAs not found" when the issuing/root CAs were not already on the box.
  It now imports the trust-anchor CAs (root first) before the leaf, the same as the key+cert install path. Found and
  verified on a live PAN-OS 12.1.9 FIPS-CC PA-VM. (`tests/test_panos_fips.py`)

## [0.3.0-beta.8] - 2026-12-05

Windows MSI fixes from the first real install (Windows Server 2025, signed 0.3.0-beta.7 MSI).

### Fixed
- `install.ps1` aborted on every host without git (`git` CommandNotFoundException under `-ErrorAction Stop`), so the
  MSI install could not finish. The build stamp now comes from `BUILD_INFO` (shipped in the MSI, packages and source
  tarball); git is only used when present.
- `msiexec /x` left the scheduled task and web server running, the `ACR HTTPS` firewall rule, and
  `C:\Program Files\ACR` (code + venv). Uninstall now runs `install.ps1 -Uninstall` first (stops the task and its
  python.exe, removes the firewall rule and the code). Data in `C:\ProgramData\ACR` is kept unless `PURGE=1`
  (`msiexec /x <msi> /qn PURGE=1`). Major upgrades do not run it.
- Betas of the same x.y.z (MSI ProductVersion is numeric, e.g. 0.3.0) installed side by side. A newer MSI now replaces
  the older one (`AllowSameVersionUpgrades`).
- `install.ps1 -Uninstall` now uses the `-Prefix`/`-Data` recorded at install time (`HKLM\SOFTWARE\Auto-Certificate-Renewal`)
  and refuses to delete a drive root or system folder.

### Added
- Apps & features shows the full version and build date (ARP comments) and links to the network-tools folder.
- CLI JSON arguments (`--settings`, `--binding`, policy/window/group specs) accept `@file.json`. Windows PowerShell 5.1
  strips the double quotes inside native-command arguments, so inline JSON did not work there.

## [0.3.0-beta.7] - 2026-12-01

### Added
- Cisco ACI placements **live-tested** on the same APIC simulator 6.2(3g): `ca-trust` / `pki-tp` (import or
  rotate a fabric `pkiTP` so LDAP-SSL, TACACS over TLS, and syslog TLS can trust that CA), `cert-auth-ca`
  (point `commRsClientCertCA` at that CA; `clientCertAuthState` stays disabled unless
  `binding.enable_client_cert` is true), and `user-cert` / `aaa-user-cert` (self-signed leaf on a local user
  only — APIC does not accept CA-signed `aaaUserCert`).
- Cisco ACI management HTTPS also live-tested with AD CS (RSA-4096) and Let's Encrypt staging (Route 53
  DNS-01, RSA-4096) including deploy, renew and rollback.

### Fixed
- Cisco ACI: refuse an expired leaf, a wrong or incomplete issuing chain, or overwrite of a key ring ACR did
  not create (including factory `default`) before changing HTTPS. Validate the issuance chain before importing
  a trustpoint.
- Cisco ACI: RSA-3072 is skipped at key-ring upload (APIC has no `mod3072`); HTTPS bind is refused if the ring
  is missing, so the previous leaf keeps serving.
- Cisco ACI: prune unused ACR-managed key rings and trustpoints when the fabric is at the 8-key-ring or
  16-`pkiTP` cap (never `default`, the current HTTPS ring, or a trustpoint still referenced by a key ring or
  client-cert CA).
- Cisco ACI: retry `aaaLogin` on HTTP 404/500/502/503 and disconnects (the simulator returned 404 HTML after
  bursts of object changes).
- Cisco ACI: `commRsClientCertCA` is written at RN `rsclientCertCA` with `tDn` only (`tnPkiTPName` is not a
  writable attribute).
- Cisco ACI: `pkiTP` import requires a self-signed root. ACME chains that omit the trust anchor are completed
  from the `extra_ca_pem` device setting, or refused with a clear error before HTTPS changes.
- Cisco ACI: ECC P-256 key rings use `eccCurve=prime256v1` (APIC rejects cryptography's `secp256r1` name).

## [0.3.0-beta.6] - 2026-12-01

### Added
- Cisco ACI (`cisco-aci`) `https-keyring` (alias `management`) is now **live-verified** on an APIC simulator
  (6.2(3g), single controller, no leaf switches). ACR imports the issuing chain as a `pkiTP` trustpoint, creates
  or reuses a `pkiKeyRing`, and points `commRsKeyRing` at it. After the change it waits for management HTTPS to
  present the new leaf and for aaaLogin to work again; rollback restores the previous key ring (often `default`).
  RSA-3072 is rejected (APIC accepts RSA 1024/2048/4096 or ECC). The session sends the `APIC-challenge` token
  required for writes. See docs/PLACEMENT.md for simulator limits.

## [0.3.0-beta.5] - 2026-12-01

### Added
- F5 binding `httpd` (alias `management`) rotates the BIG-IP Configuration utility / iControl REST certificate.
  The cert and key are staged under `/config/httpd/conf/ssl.crt` and `ssl.key` (not the default `server.crt` /
  `server.key` names). ACR runs `tmsh modify sys httpd` with `ssl-certfile` and `ssl-certkeyfile` together so
  Apache `ssl.conf` is rewritten and httpd restarts. A pre-change snapshot is stored for rollback. After every
  change ACR waits until management HTTPS presents the new leaf (serial / SHA-256) and iControl login works
  again. SSH is not changed. If 443 does not come back with the new certificate, the previous cert is restored
  automatically (over SSH if REST is down). Leftover httpd processes that hold :443/:80 after a failed stop
  are reaped over SSH, then `bigstart start httpd`. Auth tokens are deleted on session reset so a restart
  cannot exhaust the login-token cap.

### Changed
- F5 `httpd` deploy, rollback, redeploy and renew-now were **tested live** on BIG-IP 17.1.2.2 (198.51.100.251,
  hostname F5.example.com) on 2026-12-01, 1:13–1:14 PM CST. The expired `*.example.com` wildcard was
  replaced with a lab-CA certificate for `F5.example.com` (AD CS denied that name — not in the permitted
  list; Let's Encrypt was not used). The renewed certificate (version 71) was left in place. See docs/PLACEMENT.md.

## [0.3.0-beta.4] - 2026-12-01

### Fixed
- F5 `server-ssl` rollback now restores the previous cert, key and chain as they were (a snapshot taken at bind time).
  Rolling back a profile that used BIG-IP's built-in `default.crt` + `default.key` no longer PATCHes the key as
  `default.crt`, which BIG-IP rejects with HTTP 400 ("File object by name ... is missing"). A legacy `prev_binding`
  that is only the cert name still resolves `.crt` to a matching `.key` when that key exists.

### Changed
- F5 `server-ssl` new placement, rotate-in-place, renew and rollback are **tested live** on BIG-IP 17.1.2.2
  (Let's Encrypt staging for a new profile; lab CA for rotation of an existing profile). See docs/PLACEMENT.md.

## [0.3.0-beta.3] - 2026-12-01

### Added
- docs/PLACEMENT.md: new placement vs rotate-in-place matrix for every adapter and binding (live / unit / inferred).
- PAN-OS GlobalProtect bindings, **tested live** on the FIPS-CC PA-VM (11.1.6-h7) and a PA-440 (normal mode):
  `gp-portal` / `gp-gateway` (point an existing portal or gateway at an ACR SSL/TLS profile, or rotate the certificate
  inside its existing profile; rollback restores the previous reference and certificate) and `certificate-profile`
  (CA chain for client-certificate auth: create a new profile, or replace an expiring CA named in `match_ca` and earlier
  `acr-ca-*` entries while keeping other CAs and their OCSP settings; rollback restores the exact CA list).
- GlobalProtect bindings also **tested live through Panorama** (11.1.13-h17, template-stack push to the PA-VM).
- FortiGate `sslvpn` binding **tested live** (FIPS-CC 61E, lab SSL VPN): deploy, renew, rollback.
- FortiGate `user-peer` binding: CA of a PKI user (`config user peer`) for certificate authentication; new acr-* peer or
  rotate the CA of an existing peer; rollback. Needs User & Device read-write on the API profile.
- F5 `server-ssl` binding: create a server-ssl profile from /Common/serverssl or swap cert/key/chain in place; rollback.

### Fixed
- Trust-list placements (PAN-OS certificate profile, FortiGate PKI peer) use only the certificate's own
  signature-checked issuance path, never an unrelated `extra_ca_pem` root (which would have trusted, for example,
  every Let's Encrypt client certificate).
- PAN-OS certificate-profile deploy when the keypair was already on the device (install skipped) now finds the chain.

## [0.3.0-beta.2] - 2026-12-01

### Added
- PAN-OS FIPS-CC support, **tested live** on a PA-VM running PAN-OS 11.1.6-h7 in FIPS-CC mode (standalone) with AD CS
  and Let's Encrypt (staging and production) certificates: FIPS-CC is detected from `show system info`; key size and
  signature digest are checked before any change; the CA chain is imported root first; the leaf is imported as PEM
  with a PKCS#8 key encrypted with PBES2/AES-256 (PKCS#12 stays the default in normal mode). Device settings
  `fips_cc` (override) and `import_format` (`pem` / `pkcs12`).
- PAN-OS: when the chain's root is neither issued nor on the device (ACME cross-signed chains), ACR stops before any
  change and names the root to add with `extra_ca_pem` (PAN-OS FIPS-CC otherwise refuses the import with "required CAs not found").
- `acr set-device-settings DEVICE --settings JSON [--pem-file KEY=PATH]` to change device settings (for example
  `extra_ca_pem`) without re-adding the device.
- FIPS-CC guidance in the GUI: devices list and device page show a FIPS-CC badge and the extra steps for that vendor
  (chain first, encrypted PKCS#8, key/digest minimums, Panorama must also be FIPS-CC, factory reset, SSH service
  restart, no pre-FIPS backup restore for admin accounts).
- docs/VENDOR-API-SETUP.md: step-by-step least-privilege API account setup for PAN-OS, Panorama and FortiGate.
- Cisco ACI (APIC) adapter `cisco-aci`, **inferred / untested** (built from Cisco's public APIC REST docs, mock-tested
  only): pkiTP trustpoint, pkiKeyRing, commHttps key ring rebind and rollback.
- FortiGate FIPS-CC: Let's Encrypt staging and production tested live (FortiOS 7.4.9) with `extra_ca_pem`.

### Fixed
- Post-deploy cleanup could delete the object the deploy had just replaced when a renew followed a manual rollback,
  so the next `acr rollback` failed (seen live on PAN-OS). Cleanup now never removes the rollback target.
- PAN-OS FIPS-CC: a rejected PKCS#12 import (PAN-OS 11.1: "format 'pkcs12' is not an allowed keyword") now says to
  drop `import_format`; the chain hint is only added to chain errors.

### Fixed
- FortiGate: live-tested on a FortiGate 61E (FortiOS 7.4.9, FIPS-CC). The CA chain is now imported root-first before the
  leaf (FIPS-CC refused the leaf otherwise), and a leaf without Basic Constraints is refused before any change.
- FortiGate: the ACR test `ssl-ssh-profile` is created by cloning `deep-inspection` (a plain create fails FortiOS 7.4
  validation but still saves the object), a half-made profile is deleted, and a profile in re-sign mode is refused
  (FortiOS ignores `server-cert` there).
- FortiGate: every binding is verified by API read-back, then by TLS handshake when `verify_port` is set; the admin HTTPS
  restart during an `admin-gui` change no longer fails the deploy; rollback of an ACR-created profile deletes it so the
  import can be removed; already-imported CAs are recognised (FortiOS 7.4 lists them without PEM).

### Added (FortiGate)
- FortiGate: HA (FGCP) primary check and cluster checksum wait, `extra_ca_pem` trust anchors, FIPS-CC detection in
  preflight, inventory usage for admin-gui / sslvpn / ssl-ssh-profile. Least-privilege API profile in docs/REQUIREMENTS.md §4.11.
- AD CS: the default Microsoft policy module omits Basic Constraints on end-entity certificates (template flags and
  request-extension lists are not enough). Use the TameMyCerts policy module (Apache 2.0) to add CA:FALSE on the
  device template so FIPS-CC FortiGates can import those leaves. A generic policy file is in docs/ADCS.md. ACR still
  refuses a FIPS-CC deploy if the leaf lacks the extension.
- Docs: FortiGate is listed as live-verified (README, FIREWALL-REQUIREMENTS). FIPS-NIST notes official PAN-OS FIPS-CC
  certificate import rules (CA chain first, RSA 2048+ or ECDSA 256+, SHA-256+, PKCS#8); that path is not live-tested.

## [0.3.0-beta.1] - 2026-11-30

First public beta.

### Added
- Signed releases: DEB, RPM, MSI, source tarball and container image, with `SHA256SUMS` signed by a pinned Ed25519 key (plus GPG).
- `acr update`: check, download, verify, back up, upgrade, migrate, health-check, and roll back automatically on failure.
  Supports `--check-only`, `--version`, and offline `--from DIR`. It never runs by itself.
- Optional "update available" notice in the GUI (`ACR_UPDATE_CHECK=true`, off by default).
- `acr migrate`; `/healthz` now reports the version.
- Requirements, firewall, packaging and updating guides (docs/REQUIREMENTS.md, FIREWALL-REQUIREMENTS.md, PACKAGING.md, UPDATING.md).
- Device-side key generation on PAN-OS and BIG-IP; HA awareness for PAN-OS and BIG-IP.
- Network TLS discovery, CT monitoring, revocation and CRL/OCSP checks.
- Encrypted backups, active/passive HA mode, and Prometheus metrics with alert rules.
- JEA endpoints for IIS and AD CS (least privilege on Windows).
- Production release signing keys (Ed25519 `acr-release-2026-1` pinned in `acr update`, GPG for packages and
  `SHA256SUMS.asc`); fingerprints and manual verification in docs/UPDATING.md. Key rotation: `SHA256SUMS.sig` may carry
  old + new signatures, and `REVOKED_KEYS` blocks retired keys.

### Changed
- The package name is `auto-certificate-renewal` (Ubuntu ships an unrelated `acr`). The command is still `acr`.
- The license is Apache-2.0, as part of network-tools.

### Security
- The pre-publication lab signing key is revoked; no public release is signed with it.

## [0.2.0] - 2026-11-30

Internal pre-release: issuance (ACME DNS-01 with Route 53, AD CS), deploy and rollback adapters, RBAC and approvals, scheduling,
the export fallback, and the FIPS-aligned crypto policy. Not published.
