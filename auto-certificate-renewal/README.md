# Auto-Certificate-Renewal (ACR) · 1.0.2

ACR is one small server that gets TLS certificates from your certificate authority, installs them on your firewalls,
load balancers, routers and web servers, checks that each device is really serving the new certificate, and renews them
before they expire. It is free, self-hosted, and keeps your keys and credentials on your own server.

![ACR home page with four certificates installed on four devices (synthetic example data)](docs/images/home-light.png)

## Why now: certificate lifetimes are shrinking

The CA/Browser Forum, whose rules browsers enforce for publicly trusted TLS certificates, adopted
[Ballot SC-081v3](https://cabforum.org/2025/04/11/ballot-sc081v3-introduce-schedule-of-reducing-validity-and-data-reuse-periods/)
in April 2025. The maximum validity is set by issue date in section 6.3.2 of the
[TLS Baseline Requirements](https://github.com/cabforum/servercert/blob/main/docs/BR.md):

| Certificate issued | Maximum validity | Renewals per certificate per year (at least) |
|---|---|---|
| before 15 March 2026 | 398 days | 1 |
| 15 March 2026 to 14 March 2027 | **200 days** (in force now) | 2 |
| 15 March 2027 to 14 March 2029 | 100 days | 4 |
| from 15 March 2029 | **47 days** | 8 |

Renewing by hand once a year was annoying. Eight times a year on every firewall, VIP and appliance is how certificates
expire and outages happen. ACR does the renewal, the install and the check for you. Private CAs (for example Microsoft
AD CS) are not bound by these limits, but ACR handles them the same way.

## What it does

1. **Gets the certificate**: Let's Encrypt or another ACME CA (DNS-01 on AWS Route 53 or Cloudflare), Microsoft AD CS, an OpenSSL CA,
   or a built-in lab CA for testing. It renews inside the CA's suggested window (ARI) or at two-thirds of the lifetime.
2. **Installs it**: imports the key and chain on the device and points the service at it (an SSL/TLS profile, a VIP
   profile, a trustpoint, an IIS binding, nginx files and so on), then commits or saves.
3. **Proves it worked**: reads the certificate back from the device and, where the service listens, opens a TLS
   connection and compares the served certificate. If that fails, it **rolls back** to the previous certificate.
4. **Keeps a record**: hash-chained audit log, per-binding status, Prometheus metrics, optional two-person approvals.
5. **Exports keys when you need them**: one certificate, or **Export all keys** (`acr export-all`) as a single
   encrypted archive (password, or an admin X25519 public key). The same policy as a single-cert export applies.

New installs start in **safe mode**: ACR reads devices and plans every step, but changes nothing until you turn safe mode off.

![Bindings page: where each certificate is installed and when it renews (synthetic example data)](docs/images/bindings-light.png)

## Supported devices and CAs

**Live-verified** means run end to end against real equipment (versions below). **Simulated** means tested against a
fake. **Inferred** means written from vendor documentation only and never run against a real device. Full evidence,
dates and what was not tested: **[docs/TESTING-STATUS.md](docs/TESTING-STATUS.md)**.

| Device | Status | Tested on |
|---|---|---|
| Apache httpd (Linux, SSH) | Live-verified | Ubuntu 24.04 |
| Cisco ACI (APIC) | Live-verified on the simulator | APIC simulator 6.2(3g); hardware fabrics not tested |
| Cisco FTD (FDM) | Live-verified | FTDv 7.4.2; internal certificate + management web |
| Cisco IOS XE | Live-verified | Catalyst 8000V 17.18; trustpoint + HTTPS server (RSA only on this build) |
| F5 BIG-IP | Live-verified | BIG-IP 17.1.2 and 17.5.1; client-ssl / server-ssl profiles, multi-VIP, management (httpd) |
| Fortinet FortiGate | Live-verified | FortiGate 61E, FortiOS 7.4.9 in FIPS-CC mode; SSL inspection profile, admin GUI, SSL VPN |
| HAProxy (Linux, SSH) | Live-verified | Ubuntu 24.04, HAProxy 2.8 |
| Linux / PEM files over SSH | Live-verified | Ubuntu 24.04 |
| Microsoft IIS | Live-verified | IIS 10 on Windows Server 2025 (WinRM HTTPS, least-privilege JEA) |
| MikroTik RouterOS | Live-verified | CHR 7.24; certificate import, www-ssl |
| Netgate pfSense | Live-verified | pfSense 2.9.2; web GUI |
| nginx (Linux, SSH) | Live-verified | Ubuntu 24.04 |
| Palo Alto PAN-OS (direct and through Panorama) | Live-verified | PA-440 11.1.6, PA-VM 12.1.9 and 11.1.6 in FIPS-CC mode, Panorama 11.1.13; SSL/TLS profiles, management, GlobalProtect |
| Kubernetes TLS Secret | Live-verified | k3s v1.37.3 (single node); update, renew, rollback, first create, RBAC limits |
| Tomcat (Linux, SSH) | Live-verified | Ubuntu 24.04, Apache Tomcat 10.1, OpenJDK 21 |
| VyOS | Live-verified | VyOS 2026.11 rolling; HTTPS API |
| Aruba CX, Check Point, Cisco ASA, FortiManager, iDRAC, iLO, Juniper SRX, NetApp ONTAP, NetScaler, Strata Cloud Manager, vCenter, VMware ESXi | Inferred | vendor documentation only ([docs/ADAPTERS.md](docs/ADAPTERS.md)) |

| CA | Status |
|---|---|
| Let's Encrypt (ACME, DNS-01 on Route 53 or Cloudflare), staging and production | Live-verified |
| Microsoft AD CS over WinRM (least-privilege JEA) | Live-verified on Windows Server 2025 |
| OpenSSL CA (local or on a Windows CA host), including ML-DSA post-quantum certificates | Live-verified |
| ZeroSSL, Google, Buypass, SSL.com, DigiCert ACME; HashiCorp Vault PKI, AWS Private CA, EJBCA, Keyfactor, DigiCert, Sectigo, Venafi | Inferred ([docs/CA-PROVIDERS.md](docs/CA-PROVIDERS.md)) |

Encryption levels (RSA 2048 to 4096, ECDSA P-256/384/521, ML-DSA-44/65/87) and which device takes which:
[docs/ENCRYPTION-LEVELS.md](docs/ENCRYPTION-LEVELS.md). ACR refuses a level a device cannot use before it changes anything.

**Unattended renewal soak (passed):** 24 hours on 2026-12-06–07 (America/Chicago) against the lab devices with 45-minute
certificates, including a service restart and a forced kill part way. All 12 targets completed 56–57 renew, install and
verify cycles with no failures. Details: [docs/TESTING-STATUS.md](docs/TESTING-STATUS.md#unattended-renewal-soak).

## Quick start

Runs on Ubuntu / Debian, RHEL / Rocky / Alma 8+, Docker / Podman, or Windows (the MSI is tested on Windows Server 2025).
Live-tested Linux hosts (alphabetical): Fedora 45, Rocky Linux 9.9, Rocky Linux 10.3 (SELinux enforcing; native install and rootless Podman) and Ubuntu 24.04. See [docs/REQUIREMENTS.md](docs/REQUIREMENTS.md#11-platforms).

1. Download the package for your system from the latest `acr-v…` release of this repository and check it against the
   signed `SHA256SUMS` ([docs/UPDATING.md](docs/UPDATING.md)).
2. Install it ([INSTALL.md](INSTALL.md)), for example on Ubuntu:
   ```sh
   sudo apt-get install ./auto-certificate-renewal_<version>-1_all.deb
   ```
3. Open `https://<server>:8443` and sign in as `admin` with the password in `<data>/initial_admin_password`.
4. Add a CA, a certificate and a device, then bind them with a dry run first ([USAGE.md](USAGE.md)):
   ```sh
   acr add-issuer le-staging acme --settings '{"directory":"letsencrypt-staging","email":"pki-team@example.com","dns":"route53"}'
   acr add-cert fw1-gui le-staging fw1.example.com --key ec256 && acr issue fw1-gui
   acr add-device fw1 panos 10.1.0.3 && echo '{"api_key": "..."}' | acr set-creds fw1
   acr add-target fw1-gui fw1 --binding '{"type":"ssl-tls-profile","name":"acr-gui","create":true}'
   acr deploy <target-id>            # dry run: shows every step, changes nothing
   ```
5. When the plan looks right, turn safe mode off (`ACR_DRY_RUN_ONLY=false`) and let the scheduler run.

Before you install, read [docs/REQUIREMENTS.md](docs/REQUIREMENTS.md) (accounts, permissions, DNS) and
[docs/FIREWALL-REQUIREMENTS.md](docs/FIREWALL-REQUIREMENTS.md) (every network flow). Updating later: `sudo acr update`
installs the next signed release with a backup and automatic rollback. On Linux you can also turn on a one-click
**Install** button (now or at a set time) once with `sudo acr update --enable-gui-install`
([docs/UPDATING.md](docs/UPDATING.md#gui-install-button-linux-opt-in)). Every page footer shows the version, build date
and a **Get the latest version** link.

![About & updates: Install now or at a set time, after an acknowledgement (synthetic example data)](docs/images/gui-about-install.png)

## Documentation

| Topic | Doc |
|---|---|
| What is proven, and how | [TESTING-STATUS.md](docs/TESTING-STATUS.md) |
| Install, use, update | [INSTALL.md](INSTALL.md) · [USAGE.md](USAGE.md) · [UPDATING.md](docs/UPDATING.md) |
| Architecture | [DESIGN.md](docs/DESIGN.md) |
| Device adapters and vendor limits | [ADAPTERS.md](docs/ADAPTERS.md) · [PLACEMENT.md](docs/PLACEMENT.md) |
| Palo Alto / Panorama / FortiGate API accounts, FIPS-CC steps | [VENDOR-API-SETUP.md](docs/VENDOR-API-SETUP.md) |
| Let's Encrypt + Route 53 or Cloudflare; AD CS and Windows least privilege | [SETUP-LETSENCRYPT.md](docs/SETUP-LETSENCRYPT.md) · [ADCS.md](docs/ADCS.md) · [JEA.md](docs/JEA.md) |
| Scheduling, maintenance windows, groups; users and approvals | [SCHEDULING.md](docs/SCHEDULING.md) · [RBAC.md](docs/RBAC.md) |
| Key storage, FIPS 140-3 / NIST, post-quantum | [KEY-STORAGE.md](docs/KEY-STORAGE.md) · [FIPS-NIST.md](docs/FIPS-NIST.md) · [PQC-COMPLIANCE.md](docs/PQC-COMPLIANCE.md) · [ENCRYPTION-LEVELS.md](docs/ENCRYPTION-LEVELS.md) |
| Backups and HA; discovery, CT monitoring, revocation | [HA.md](docs/HA.md) · [DISCOVERY-CT-REVOCATION.md](docs/DISCOVERY-CT-REVOCATION.md) |
| Signed packages | [PACKAGING.md](docs/PACKAGING.md) |
| Changes between versions | [CHANGELOG.md](CHANGELOG.md) |
| Reporting a security problem | [SECURITY.md](SECURITY.md) |

## Tests

```sh
pip install -r requirements-dev.txt
python -m pytest -q          # unit + web tests, synthetic data only, no network
```

## Your data is not included

There is no customer data, real device, key or log in this folder. Examples and screenshots use `example.com` /
`example.test` names and documentation addresses. A fresh install is empty: you add your own CAs, devices and users.

## License

Apache License 2.0, as part of [network-tools](../README.md). See [LICENSE](../LICENSE), [NOTICE](../NOTICE) and
[LEGAL.md](../LEGAL.md). Use at your own risk; read TESTING-STATUS before you trust ACR with production certificates.
