# Requirements and prerequisites

This guide lists everything a new site needs before it runs Auto-Certificate-Renewal (ACR): the server, the
public CA and DNS side, the private CA side, and an account on every device type. It is standalone: follow it
top to bottom, then work through the [pre-flight checklist](#9-pre-flight-checklist) at the end.

Every value here is a placeholder: `example.com`, `ZONE_ID`, `ACCOUNT_ID`, `DOMAIN\svc-acr`, `ca01.corp.example.com`.
Never put real keys or passwords in tickets, chat or git. ACR keeps credentials in its encrypted vault.

How much to trust each line:

- **Tested**: proven in the ACR lab (see [TESTING-STATUS.md](TESTING-STATUS.md)).
- **Code**: what ACR's code calls, checked in the source. Not tested as a minimum.
- **Vendor docs**: the minimum comes from vendor documentation and has not been tested.

Network ports, flow by flow, are in [FIREWALL-REQUIREMENTS.md](FIREWALL-REQUIREMENTS.md).

---

## 1. ACR server

### 1.1 Platforms

| Platform | Status | Install |
|---|---|---|
| Fedora 45 | Live-tested 2026-12-07 on a Fedora 45 Server VM (systemd, SELinux enforcing, firewalld, Python 3.15): signed RPM, `acr` service as user `acr`, web login, Check for updates, GUI Install rc.4 → 1.0.0, uninstall/reinstall | `install.sh` or the signed `.rpm`. firewalld blocks 8443/tcp until opened (the installer prints the command). |
| RHEL / Rocky / Alma 8 | Tested in containers (Rocky 8) | `install.sh` or the signed `.rpm` (EL8 uses `python3.11`) |
| Rocky Linux 9 (RHEL / Alma 9) | Live-tested 2026-12-12 on a Rocky Linux 9.9 VM (systemd, SELinux enforcing, firewalld; system Python 3.9, so the installer picks python3.12): `install.sh` with HTTPS /healthz, service as non-root `acr`, 0 SELinux denials, `--uninstall --purge` removes everything; rootless Podman 5.8 (uid 10001, `:Z` volume, read-only rootfs, all capabilities dropped) | `install.sh` or the signed `.rpm` |
| Rocky Linux 10 (RHEL / Alma 10) | Live-tested 2026-12-12 on a Rocky Linux 10.3 VM (systemd, SELinux enforcing, firewalld): same checks as Rocky 9; rootless Podman 6.1 | `install.sh` or the signed `.rpm` |
| Ubuntu 22.04 / 24.04, Debian 12 | Tested (Ubuntu 24.04, Python 3.12) | `deploy/linux/install.sh` or the signed `.deb` ([PACKAGING.md](PACKAGING.md)) |
| Podman (rootless) / Docker | Live-tested with rootless Podman on Fedora 45, Rocky Linux 9.9 and 10.3 (SELinux enforcing). Docker not run in the lab. | `Dockerfile`, `compose.yaml`, `deploy/podman/acr.container` |
| Windows Server 2019+ / Windows 10+ | Live-tested on Windows Server 2025 (MSI + install.ps1) | `deploy/windows/install.ps1` or the signed MSI. Needs Python 3.11+ installed for all users (git not needed). |

Do not run Docker on a host whose firewall rules you must keep unchanged. Docker rewrites iptables and turns on
IP forwarding. Use Podman, or a host where that is acceptable.

### 1.2 Sizing (estimate)

ACR is one Python process (web UI, API and scheduler) with a SQLite database. The lab ran 22 certificates, 12 devices
and 30 bindings on a small VM without measurable load. These numbers are recommendations, not measurements:

| | Minimum | Recommended (up to ~1,000 bindings) |
|---|---|---|
| vCPU | 1 | 2 |
| RAM | 1 GB | 2 GB |
| Disk | 2 GB (code + venv about 300 MB) | 10 GB (database, audit log, local backups) |

### 1.3 Software

- Python **3.11+** with `venv`, plus `openssl` and `ca-certificates`. The installers and packages pull these in.
- Python packages are pinned in `requirements.txt`: acme, boto3, cryptography, fastapi, uvicorn, jinja2,
  python-multipart, itsdangerous, httpx, paramiko, dnspython, pywinrm, pypsrp. The installer creates the venv with pip
  from PyPI. Air-gapped sites must pre-download wheels (see PACKAGING.md).
- Optional: `httpx-ntlm` (only for the AD CS `web` transport) and `python-pkcs11` (only for HSM key storage).
- systemd (Linux) or Task Scheduler (Windows) to run the service. The Linux unit is hardened
  (`systemd-analyze security` 1.7).

### 1.4 Time, DNS, certificates

- **NTP is required.** ACME, ARI renewal windows, certificate validity checks and WinRM/NTLM all fail on
  clock skew. Keep skew under 1 minute. Note that ACR stores times in UTC.
- **DNS**: the server must resolve every device management name you configure, the public ACME/AWS endpoints,
  and **every CRL/AIA URL** in the certificates it checks. See §3.4: a CDP name that only exists in AD DNS
  is invisible to a server that uses another resolver.
- The web UI starts with a self-signed P-384 certificate. Replace it with an ACR-issued certificate
  (`ACR_TLS_CERT` / `ACR_TLS_KEY`).

### 1.5 Storage, vault and backups

| Item | Location (Linux system install) | Notes |
|---|---|---|
| Database | `/var/lib/acr/acr.db` (0600, dir 0700, owner `acr`) | Certificates, versions, devices, bindings and the hash-chained audit log |
| Vault KEK | `/var/lib/acr/master.key` (0600) or `ACR_MASTER_KEY_FILE` | Encrypts every credential and private key (AES-256-GCM envelope). **Losing it means losing the vault.** HSM/TPM options: [KEY-STORAGE.md](KEY-STORAGE.md) |
| Settings | `/etc/acr/acr.env` (0640 root:acr) | Starts in dry-run mode (`ACR_DRY_RUN_ONLY=true`) |
| Backups | `acr backup` / `deploy/linux/acr-backup.timer` | The DB and the vault key go to **separate** files (X25519 + AES-256-GCM). The backup KEK private key must be kept **off the ACR host**. Test a restore before go-live. See [HA.md](HA.md) |

High availability is active/passive (`ACR_HA_ROLE=primary|standby`). A standby never issues or deploys.

---

## 2. Let's Encrypt (ACME) with Route 53 DNS-01

ACR proves domain control only with **DNS-01**, so devices need no public HTTP and wildcards work.

### 2.1 DNS zone and delegation

1. Create a **public** Route 53 hosted zone for the names you will certify, for example `example.com` or a sub-zone
   such as `lab.example.com`. Write down its ID (`ZONE_ID`).
2. At the registrar (or in the parent zone, for a sub-zone), set the NS records to the four Route 53 name servers of
   that zone. Check it with `dig +short NS example.com @8.8.8.8`. They must match the zone's delegation set.
3. Certificate names do not need A records in public DNS. Only the `_acme-challenge.<name>` TXT record has to be
   public while an order runs. ACR creates it, waits for Route 53 `INSYNC`, then deletes it, whether the order succeeds or fails (tested).
4. **CAA records** (recommended): restrict issuance to the CAs you use, for example:
   ```
   example.com.  CAA 0 issue "letsencrypt.org"
   example.com.  CAA 0 issuewild "letsencrypt.org"
   example.com.  CAA 0 iodef "mailto:security@example.com"
   ```
   Add each other public CA you use (see CA-PROVIDERS.md). A CAA record that leaves out your CA blocks issuance.

### 2.2 IAM policy (least privilege)

> **Common mistake: the zone ID is missing from the policy ARN.** Replace `ZONE_ID` in
> `arn:aws:route53:::hostedzone/ZONE_ID` with your real hosted zone ID, for example `arn:aws:route53:::hostedzone/Z0123456789EXAMPLE`.
> Use the bare ID: the ARN already contains `hostedzone/`, so do not paste `/hostedzone/Z...` after it.
> **Symptom:** `AccessDenied` ("no identity-based policy allows the route53:ChangeResourceRecordSets / ListResourceRecordSets action")
> while `GetChange` still works. ACME orders then fail before the TXT record is created.
> **Verify** with ACR's credentials (they must succeed without AccessDenied):
> ```sh
> aws route53 list-resource-record-sets --hosted-zone-id Z0123456789EXAMPLE --max-items 1
> acr check-issuer <issuer-name>
> ```
> Find the ID with `aws route53 list-hosted-zones-by-name --dns-name example.com` (as an admin; ACR's own policy does not need that call). It prints `/hostedzone/Z...`: keep only the `Z...` part.

ACR's Route 53 code calls exactly three APIs: `ChangeResourceRecordSets` (UPSERT/DELETE TXT),
`ListResourceRecordSets` (connection check) and `GetChange` (the INSYNC waiter). The zone ID is configured,
so **`ListHostedZones`, `ListHostedZonesByName` and `GetHostedZone` are not needed**. In the lab, GetHostedZone stayed denied with no
effect.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AcmeChallengeRecordsOnly",
      "Effect": "Allow",
      "Action": ["route53:ChangeResourceRecordSets"],
      "Resource": "arn:aws:route53:::hostedzone/ZONE_ID",
      "Condition": {
        "ForAllValues:StringEquals": {"route53:ChangeResourceRecordSetsRecordTypes": ["TXT"]},
        "ForAllValues:StringLike": {"route53:ChangeResourceRecordSetsNormalizedRecordNames": ["_acme-challenge.*"]}
      }
    },
    {
      "Sid": "ReadZoneRecords",
      "Effect": "Allow",
      "Action": ["route53:ListResourceRecordSets"],
      "Resource": "arn:aws:route53:::hostedzone/ZONE_ID"
    },
    {
      "Sid": "WaitForChange",
      "Effect": "Allow",
      "Action": ["route53:GetChange"],
      "Resource": "arn:aws:route53:::change/*"
    }
  ]
}
```

- The `_acme-challenge.*` record-name condition is the one in [SETUP-LETSENCRYPT.md](SETUP-LETSENCRYPT.md).
  The `RecordTypes = TXT` condition is extra hardening based on AWS docs, **not lab-tested**. If an order fails with AccessDenied, test without it.
  Normalized names are lower-case without the trailing dot.
- Use one statement per zone, or list several zone ARNs in `Resource`.
- Optional: the `acr dns-a` command creates **A records** for device names. If you use it, add a separate statement
  without the `_acme-challenge` and TXT conditions, scoped to the names you allow.
- If you want the GUI to list zones for convenience, `ListHostedZones` on `*` is harmless. ACR does not call it.

### 2.3 Credentials: IAM user, instance role or OIDC

ACR uses the standard boto3 credential chain. Use the first option that fits your environment:

| Option | When | How |
|---|---|---|
| **Instance/task role** (preferred on AWS) | ACR runs on EC2/ECS/EKS | Attach the policy to the role. No keys are stored anywhere. |
| **IAM Roles Anywhere / OIDC web identity** | On-premises with an existing PKI or IdP | `AWS_ROLE_ARN` + `AWS_WEB_IDENTITY_TOKEN_FILE`, or the Roles Anywhere credential helper in `AWS_PROFILE`. Needs `sts.amazonaws.com` reachable. **Vendor docs:** not tested with ACR. |
| **Dedicated IAM user + access key** (what the lab used) | Anywhere else | Create a user used only by ACR (for example `acr-cert-bot`) with no console access and only this policy. Put the key in the ACR vault (issuer secret `aws_access_key_id` / `aws_secret_access_key`) or in `acr.env` (mode 0600). Never put it in git. |

Rotation for access keys: create the second key, update the ACR vault, run `acr check-issuer <issuer>`, deactivate the old
key, and delete it after a week. Do this at least every 90 days. Turn on CloudTrail for Route 53 so every change ACR makes is logged.

### 2.4 ACME account, staging and production

- Issuer settings are `{"directory": "letsencrypt-staging", "email": "pki-team@example.com", "dns": "route53"}`.
  ACR generates the **ACME account key** and stores it in the vault. Expiry and account notices go to the email address,
  so use a team mailbox.
- **Always start on staging** (`letsencrypt-staging`). Switch an issuer to `letsencrypt` only after a full issue,
  deploy and verify works. Staging certificates are untrusted, which is expected.
- Let's Encrypt production limits (vendor docs, check the current values): 50 certificates per registered domain per week,
  5 duplicate certificates per week, and failed-validation limits. ACR renews inside the CA's ARI window (RFC 9773) so
  renewals are spread out.
- Public certificate lifetimes are getting shorter (CA/B Forum SC-081: 200, then 100, then 47 days). ACR is built for that.
  Make sure every device is automated before lifetimes drop.
- Other public CAs (ZeroSSL, Google, Buypass, SSL.com, DigiCert, Sectigo, Entrust) and private ACME CAs (step-ca, EJBCA)
  are in [CA-PROVIDERS.md](CA-PROVIDERS.md). Many need **EAB** credentials. Route 53 is the only DNS provider ACR has today.

---

## 3. Private CA: Microsoft AD CS

Use a private CA for management interfaces and internal names that should not appear in public CT logs.
Details and the security notes are in [ADCS.md](ADCS.md) and [JEA.md](JEA.md).

### 3.1 Directory and CA

- An AD DS domain. The lab used Windows Server 2025 at forest level 2016+. **Vendor docs:** any supported Windows Server version should work.
- An **Enterprise CA** (root or, better, subordinate), so templates and AD publication work. The lab used an Enterprise Root
  with RSA-4096, SHA-384 and a 1-year ceiling on issued certificates. In production, do not run the CA on a domain controller,
  and keep an offline root above an online issuing CA.
- CA auditing turned on (`certutil -setreg CA\AuditFilter 127`).

### 3.2 Certificate template (ACRDevice style, tested)

Duplicate *Web Server* and set:

| Setting | Value |
|---|---|
| Compatibility | Windows Server 2016+ CA / Windows 10 recipients (schema v2+) |
| Validity / renewal | 1 year / 6 weeks |
| Subject name | **Supply in the request** (ACR sends CN + SANs in the CSR) |
| EKU (Application Policies) | **Server Authentication only.** Never add Client Authentication, Smart Card Logon or Any Purpose: with "supply in request" that becomes ESC1. |
| Key usage | Digital signature + key encipherment (RSA). Digital signature only works for ECDSA. |
| Key | RSA minimum 3072 (ACR also uses 4096). ECDSA P-256/P-384 if every device supports it. Note that IOS XE 17.18 needs RSA. |
| Hash | SHA-256 or higher |
| Issuance requirements | None for unattended renewal. "CA manager approval" works too: ACR keeps the request pending and collects it later. |
| Security | Enrollment account: **Read + Enroll** only. Only CA admins get Write/Full Control (ESC4). No Autoenroll. |

Publish it with `certutil -SetCAtemplates +ACRDevice`. Turn off Web Enrollment (certsrv), or publish it over HTTPS with
Extended Protection only (ESC8).

**FortiGate FIPS-CC:** the default AD CS policy module will not put Basic Constraints (CA:FALSE) on end-entity
certificates, even if you enable the extension on the template or copy it from the CSR. FortiOS in FIPS-CC mode
refuses such a leaf. Use a policy module such as [TameMyCerts](https://github.com/Sleepw4lker/TameMyCerts)
(Apache 2.0) to add CA:FALSE on the device template. A generic policy file is in [ADCS.md](ADCS.md). Do not
mark the template as a CA template (that would issue CA:TRUE).

### 3.3 Service accounts

| Account | Used for | Rights |
|---|---|---|
| `DOMAIN\svc-acr-cert` (enrollment) | Submitting CSRs | Domain Users; Read + Enroll on the template; access to the `ACR.CertReq` JEA endpoint. **Not an admin.** Password set to never expire and stored only in the ACR vault. Rotate it at least yearly. |
| `DOMAIN\svc-acr` (IIS deploy) | Installing and binding certificates on IIS | Domain Users + Users; access to the `ACR.IIS` JEA endpoint only (§4.10). **Not an admin** after JEA is in place (tested). |
| Revocation (optional) | `acr revoke` for AD CS certificates | The CA officer right "Issue and Manage Certificates", scoped to the template. **Code only:** the lab account was not granted it. |
| `DOMAIN\acr-breakglass` | Recovery if JEA breaks | Local/domain admin, used **only** to fix or remove JEA. Long random password kept in a vault. Disable it once your normal admin access is confirmed. Audit every logon. |

### 3.4 CDP/AIA publishing and resolvability (lesson from the lab)

- Publish the CRL and CA certificate over **HTTP** (not HTTPS) at a short, stable name, for example
  `http://pki.corp.example.com/`. An IIS site pointed at `C:\Windows\System32\CertSrv\CertEnroll` works. Add the
  HTTP URL to the CA's CDP and AIA extensions **before** issuing, then run `certutil -crl`.
- **Every client that checks revocation, ACR included, must be able to resolve and reach that name.** In the lab the
  CDP name existed only in AD DNS. The ACR server used a different resolver, so every AD CS certificate showed
  "revocation not checkable". Fix: add the record wherever clients resolve. That could be a conditional forwarder on the
  network's resolver to AD DNS, or a record in the public or split-horizon zone. A public A record pointing to a private
  IP works, but it reveals the address. Note that resolvers cache NXDOMAIN (15 minutes in the lab), so a fix can take that long to show.
- LDAP CDPs (`ldap:///CN=...`) are only usable by domain members. ACR skips them as "not checkable".
- Distribute the root CA certificate to every client that connects to services with these certificates (see ADCS.md, "Trust-chain distribution").

### 3.5 WinRM over HTTPS and JEA

- A WinRM **HTTPS** listener on 5986 with a certificate. ACR pins its SHA-256 (`winrm_cert_sha256`) and sends no
  credentials if the pin does not match. Allow 5986 inbound only from the ACR server. Do not use the HTTP listener (5985).
- Authentication is NTLM inside TLS (code). Kerberos is not used, so ACR needs no Kerberos/LDAP ports.
- Install the JEA endpoints elevated, on the CA host and on each IIS server:
  `deploy/windows/jea/Install-AcrJea.ps1 -IisAccount DOMAIN\svc-acr -CertreqAccount DOMAIN\svc-acr-cert -CaConfig 'ca01.corp.example.com\Example Issuing CA' -Templates ACRDevice`.
  - Registering an endpoint restarts WinRM. If you run it over WinRM, add `-AsTask`. In the lab, running it directly cut the session for about 3 minutes.
  - In ACR, set the device setting `jea_configuration: "ACR.IIS"` and the issuer setting `jea_configuration: "ACR.CertReq"`.
  - Verify one deploy and one issuance, **then** remove the accounts from Administrators and Remote Management Users (tested).
  - Rollback: `Install-AcrJea.ps1 -Remove` and re-add the group membership with the break-glass account.
- Without JEA (not recommended), a non-admin WinRM account needs `Remote Management Users` and a WinRM RootSDDL entry
  `(A;;GXGR;;;RM)`. Some builds leave that entry out. IIS deploys need local admin without JEA.

---

## 4. Device accounts and permissions

General rules for every device:

- Give ACR **its own account**: a dedicated name, used for nothing else, with the minimum role below. PAN-OS partial commits rely on it.
- Allow ACR's source IP only (trusted hosts / management ACLs), and allow management over HTTPS/SSH only.
- After every deploy, ACR checks that management still answers and that the served certificate's SHA-256 matches. On failure it rolls back.
  For that check to work, the binding's `verify_port` must be reachable (see FIREWALL-REQUIREMENTS.md).
- Object names are `acr-<label>-<YYYYMMDD>-v<n>` (31 characters max). ACR deletes only objects named `acr-*` that are no longer bound.
- Certificates generated on the device itself (`key_location: device`) work on PAN-OS and BIG-IP (tested). Their keys can never be exported.

### 4.1 PAN-OS firewall (direct), tested on PA-440 PAN-OS 11.1

ACR uses the **XML API** only (code): `type=keygen` (only when you give username/password instead of an API key), `type=import`
(certificate + key, chain CAs), `type=config` (get/set/edit/delete under certificates, SSL/TLS service profiles and
`deviceconfig system ssl-tls-service-profile` for the management certificate), `type=commit` (a partial commit of ACR's own admin) and
`type=op` (show jobs, system info, HA state, `request certificate generate` for device-generated keys, HA sync).

Admin role (Device → Admin Roles → Add). This is the minimum **derived from the code** and from the Panorama role tested in §4.2.
The PA-440 lab used a broader automation role; this exact firewall role was **tested live on the FIPS-CC PA-VM (PAN-OS 11.1.6-h7)**: import, config, commit, op, renew and rollback worked, and `type=export`, `log` and `report` were refused (HTTP 403). Step-by-step: [VENDOR-API-SETUP.md](VENDOR-API-SETUP.md). **XML API tab:** Configuration, Operational Requests, Commit and Import **enabled**.
Report, Log, User-ID, Export and IoT **disabled**. **Web UI and REST API:** everything disabled. **Command Line:** None.

Equivalent configuration (firewall):

```xml
<entry name="acr-cert">
  <description>ACR certificate automation (XML API only)</description>
  <role><device>
    <xmlapi>
      <config>enable</config><op>enable</op><commit>enable</commit><import>enable</import>
      <report>disable</report><log>disable</log><user-id>disable</user-id><export>disable</export><iot>disable</iot>
    </xmlapi>
  </device></role>
</entry>
```

```
set shared admin-role acr-cert role device xmlapi config enable
set shared admin-role acr-cert role device xmlapi op enable
set shared admin-role acr-cert role device xmlapi commit enable
set shared admin-role acr-cert role device xmlapi import enable
set mgt-config users acr-cert permissions role-based custom profile acr-cert
set mgt-config users acr-cert password
```

- The PAN-OS XML API cannot restrict `config` to an xpath. The role can write any configuration through the API,
  so treat the API key as highly privileged. Store it only in the ACR vault, limit it with a permitted-IP list, and set the API key lifetime.
- One-time manual step: point the Management, GlobalProtect or Captive Portal settings at an ACR-managed SSL/TLS profile. After that, ACR rotates the certificate inside that profile.
- HA pairs: run ACR against the active member. ACR refuses passive members and syncs the config to the peer. **The HA path is simulated:** the lab has no HA pair.

### 4.2 Panorama (template / template stack push), tested on Panorama 11.1.13

The same XML API types as above, plus `type=commit` with `action=all` for the template-stack push. Tested: the `acr-cert` role
below imported into a template, committed and pushed the stack to a managed PA-VM.

```xml
<entry name="acr-cert">
  <description>ACR certificate automation (XML API only: config, op, commit, import)</description>
  <role><panorama><xmlapi>
    <config>enable</config><op>enable</op><commit>enable</commit><import>enable</import>
    <report>disable</report><log>disable</log><user-id>disable</user-id><export>disable</export><iot>disable</iot>
  </xmlapi></panorama></role>
</entry>
```

- Create it under Panorama → Admin Roles (type Panorama) at `/config/shared/admin-role`. The admin is
  `<permissions><role-based><custom><profile>acr-cert</profile></custom></role-based></permissions>`. Commit.
- ACR device settings: `{"mode": "panorama", "template": "TPL-...", "template_stack": "TS-..."}`. Certificates land in
  the template's shared location, and firewalls get them on the push. Device-generated keys are refused for template targets.
- **Panorama's own management certificate**: binding `management`, using the same role (tested on Panorama and on a PA-VM).
  On rollback to "default", PAN-OS regenerates a new self-signed certificate. The original factory certificate cannot be restored.
- **Vendor docs, not tested:** an access-domain-restricted Device Group and Template Admin role. The lab used a Panorama-wide custom role.

### 4.3 F5 BIG-IP, tested on 17.1.2.2

iControl REST (code): `/mgmt/shared/authn/login` (token), `/mgmt/shared/file-transfer/uploads`,
`/mgmt/tm/sys/crypto/{cert,key}`, `/mgmt/tm/sys/file/ssl-cert`, `/mgmt/tm/ltm/profile/client-ssl`, `/mgmt/tm/ltm/virtual`
(read, for VIP discovery), `/mgmt/tm/sys/config` (save), `/mgmt/tm/cm/*` (failover/sync status, config-sync) and
`/mgmt/tm/util/bash`.

| Need | Role |
|---|---|
| Upload, install and bind client-ssl, save | **Certificate Manager** can manage certificates and keys, but profile edits and save need **Manager** on the partition (vendor docs) |
| Removing uploaded files, device-generated keys (`tmsh ... gen-csr` via util/bash), config-sync | **Administrator** with terminal access `tmsh`. util/bash needs Administrator (vendor docs). This is what the lab used. |

- Partition: `settings.partition` (default `Common`). Scope the account to that partition when you do not use the bash-based features.
- Use a local account with REST access, or a remote-auth role mapping. The lab used a local admin.
- **RSA-3072 is not supported by TMOS** for device-generated keys (only 1024/2048/4096). ACR refuses it, so use rsa4096 or ec256/ec384
  (tested: rsa3072 → "invalid property value", clean rollback). Imported RSA-3072 keys work.
- HA: point ACR at the active unit. It refuses STANDBY members of a sync group and runs config-sync after saving. **The HA path is simulated.**
- Not covered: the management GUI certificate (httpd).

### 4.4 Cisco IOS XE (Catalyst 8000V), tested on 17.18.05

SSH CLI only (code). RESTCONF is **not used**: IOS XE 17.x has no RESTCONF/YANG write model for PKCS#12 import.

- A local user with **privilege 15** (needs `configure terminal`, `crypto pki import <tp> pkcs12 terminal`,
  `crypto key zeroize`, `no crypto pki trustpoint`, `ip http secure-trustpoint`, `write memory`). An `enable_password` is used if the
  user lands at a lower level. **Vendor docs, not tested:** a custom privilege level with exactly those commands.
- Requires `ip ssh version 2`, a VTY line with `transport input ssh`, and `ip http secure-server` for the HTTPS binding.
- **Use RSA keys (rsa3072).** IOS XE 17.18 rejects ECDSA in PKCS#12 import (`PKI-3-PKCS12_IMPORT_FAILURE`, tested).
  The bundle carries only the issuing CA, because a full chain overflows the terminal paste buffer.

### 4.5 Cisco FTD (FDM-managed), tested on FTD 7.4.2

The FDM REST API `/api/fdm/latest` (code): internalcertificates and trusted CA objects, `devicesettings/default/webuicertificates`
(management web certificate), and `operational/deploy`.

- An FDM user with the **Administrator** role. Deploy and web-certificate changes need it (vendor docs). The lab used the FDM admin.
- ACR deploys only when no **other** pending changes exist, so it never deploys someone else's work.
- **FMC-managed FTD is not supported yet.** That needs the FMC API, which is planned. Remote-access VPN and decryption bindings are not automated.

### 4.6 pfSense, tested on 2.9.2

There is no official REST API. ACR runs pfSense's own PHP certificate functions (code) in one of two ways:

- `transport: gui` (default): HTTPS login + **Diagnostics → Command Prompt** (Execute PHP). The user needs the privilege
  **"WebCfg - Diagnostics: Command"**. That privilege is effectively root, so use a dedicated user and restrict the GUI to ACR's IP.
- `transport: ssh`: an account with a shell that can run `php` (admin/root).

Rebinding the web GUI restarts it, and ACR waits for it to come back.

### 4.7 VyOS, tested on 2026.11 rolling

SSH (code): `configure`, `set pki certificate <name> ...`, `set service https certificates certificate <name>`, `commit`, `save`.

- A `system login user` account (VyOS login users are configuration-capable, which is needed). Use key-based SSH and allow
  only ACR's IP.
- Binding `https` turns on the VyOS HTTPS API service if it was off.

### 4.8 MikroTik RouterOS (CHR 7.24), tested for import only

SSH + SFTP (code): upload `.crt`/`.key`, `/certificate import`, `/certificate print`, `/ip service set www-ssl|api-ssl certificate=`.

- Create a user group with policies **ssh, ftp (SFTP), read, write, policy** and nothing else (code/ADAPTERS.md), and a user in it, restricted
  with `address=` to ACR's IP.
- Tested: import + chain and setting the www-ssl certificate. The served-certificate TLS check was **not** run, because www-ssl stays disabled in the lab.

### 4.9 Linux targets: nginx, Apache, PEM files, tested on Ubuntu 24.04

SSH/SFTP as a dedicated user (key-based). ACR writes the certificate and key files, keeps `.acr-prev` copies, runs the config test, then reloads.

ACR runs the binding's `reload_cmd` as `sudo -n <reload_cmd>` (code). The defaults are
`sh -c 'nginx -t -q && systemctl reload nginx'` and `sh -c 'apachectl configtest && systemctl reload apache2'`.
Do not allow `sh` in sudoers. Use a root-owned wrapper instead and point `reload_cmd` at it:

```
# /usr/local/sbin/acr-reload-nginx  (root:root 0755)
#!/bin/sh
set -e
/usr/sbin/nginx -t -q
exec /usr/bin/systemctl reload nginx

# /etc/sudoers.d/acr  (root 0440; check with visudo -cf). Only the wrappers, no arguments.
acr-deploy ALL=(root) NOPASSWD: /usr/local/sbin/acr-reload-nginx "", /usr/local/sbin/acr-reload-apache ""
```

ACR binding settings: `{"reload_cmd": "/usr/local/sbin/acr-reload-nginx", "sudo": true}`. Make the Apache wrapper the same way
(`apachectl configtest` then `systemctl reload apache2`, or `httpd` on RHEL). The lab used a NOPASSWD sudo account. The wrapper
form is the recommended minimum and is **not lab-tested** as written.

- Give the user write access to **only** the certificate directory, without sudo. For example, `/etc/ssl/acr/` owned by `acr-deploy:ssl-cert`,
  with the directory at 0750, the key at 0640 and group read for the web server. Point `ssl_certificate` / `SSLCertificateFile` at
  `settings.fullchain_path` and the key directives at `settings.key_path` once.
- The user needs no shell beyond running these commands. Restrict the key in `authorized_keys` to `from="<ACR IP>"`.

### 4.10 Microsoft IIS, tested on Windows Server 2025 / IIS 10, through JEA

- A WinRM HTTPS listener (5986, pinned) and the `ACR.IIS` JEA endpoint (§3.5). The deploy account is non-admin. The endpoint runs as a
  temporary virtual account and allows only: PFX import into `LocalMachine\My` (FriendlyName `acr-*`, non-exportable key), HTTP.sys
  SNI/IP binding add/update/remove, an inventory read, and removal of unbound `acr-*` certificates.
- Transcripts are written to `C:\ProgramData\ACR\JEA\Transcripts`. The PFX passphrase is sent as a SecureString and does not appear in transcripts.

### 4.11 Fortinet FortiGate, tested on FortiGate 61E FortiOS 7.4.9 (FIPS-CC mode)

ACR talks to the FortiOS REST API with an API user (`config system api-user`). Give it its own admin profile with only
what ACR needs (tested; anything less returns HTTP 403):

```
config system accprofile
    edit "acr-cert"
        set scope global
        set secfabgrp none
        set ftviewgrp none
        set authgrp none
        set sysgrp custom
        set netgrp none
        set loggrp none
        set fwgrp custom
        set vpngrp read-write
        set utmgrp none
        set wanoptgrp none
        set wifi none
        config sysgrp-permission
            set admin none
            set upd none
            set cfg read-write
            set mnt none
        end
        config fwgrp-permission
            set policy none
            set address none
            set service none
            set schedule none
            set others read-write
        end
    next
end
config system api-user
    edit "acr-cert"
        set accprofile "acr-cert"
        set vdom "root"
        config trusthost
            edit 1
                set ipv4-trusthost <ACR server IP> 255.255.255.255
            next
        end
    next
end
execute api-user generate-key acr-cert
```

| Permission | Why |
|---|---|
| VPN read-write | Import and delete local certificates, import CA certificates, download certificates for read-back, SSL VPN `servercert` |
| Firewall custom, "Other" read-write | `firewall/ssl-ssh-profile` (only for the `ssl-ssh-profile` binding) |
| User & Device (`authgrp`) read-write | `user/peer` (only for the `user-peer` binding: PKI user CA placement; tested 2026-12-01, HTTP 403 without it) |
| System custom, "Configuration" read-write | `system/global admin-server-cert` (only for the `admin-gui` binding); also reads HA state, FIPS-CC state and system status |
| Everything else none; CLI get/show/execute/config/diagnose disabled | Not used |
| Trusted host = the ACR server /32 | API keys are only accepted from trusted hosts |

Drop the System or Firewall permission when you do not use that binding. Store the key only in the ACR vault
(`acr add-device NAME fortigate HOST --creds-stdin` with `{"api_key": "..."}`).

Notes from the lab run:
- **FIPS-CC mode** (`config system fips-cc`): FortiOS refuses a leaf whose root and intermediates are not already CA
  certificates on the device, and a leaf without the Basic Constraints extension. ACR imports the chain root-first before
  the leaf and checks Basic Constraints before changing anything. For AD CS, the default policy module omits Basic
  Constraints on end-entity certificates: use a policy module such as TameMyCerts to add CA:FALSE (§3.2, [ADCS.md](ADCS.md))
  or use another issuer. ACME chains do not include the root: give it with the `extra_ca_pem` device setting.
- **Rebinding `admin-gui` restarts the HTTPS admin service**, which is also the REST API (same port). The GUI drops for a few
  seconds; ACR retries the read-back and the handshake. Test with `verify_port` set, and keep an SSH or console path.
- **ssl-ssh-profile**: FortiOS uses `server-cert` only in replace mode (server protection) with deep inspection. ACR refuses
  a profile in re-sign mode. With `"create": true` ACR clones `deep-inspection` (or `clone_from`) into an `acr-*` profile.
- **HA (FGCP)**: point ACR at the primary (preflight refuses a secondary unless `allow_secondary`); after a change ACR waits
  (`ha_sync_wait`, default 60 s) for the cluster checksums to match.

### 4.12 Other adapters (inferred or untested)

FortiManager, Cisco ASA, Juniper SRX, Aruba CX,
NetScaler, Check Point, Strata Cloud Manager, vCenter, ESXi, NetApp ONTAP, iDRAC, iLO, Kubernetes, HAProxy, Tomcat
and UniFi are **not tested on real equipment**. Their permission notes come from vendor documentation (see each
section of [ADAPTERS.md](ADAPTERS.md)). Run them in dry-run mode first, and expect to adjust the role.

---

## 5. Reports, alerts, monitoring

| Sink | Requirements |
|---|---|
| Git report sink | `ACR_REPORT_GIT_DIR=<local clone>`, optional `ACR_REPORT_GIT_SUBDIR`, `ACR_REPORT_GIT_PUSH=true`. Use a **private** repo and a deploy key with write access to that repo only (SSH 22 or HTTPS 443 to the git host). Reports contain names, expiry dates and fingerprints, never keys. |
| Email | **Off by default.** `ACR_SMTP_ENABLED=true`, `ACR_SMTP_HOST/PORT/FROM/TO`, and optionally `ACR_SMTP_USER/PASSWORD`. **STARTTLS on 587 or implicit TLS on 465 is mandatory**: plaintext SMTP is never used. Use a relay that allows the From address (SPF/DKIM aligned). |
| Prometheus | `/metrics` needs `ACR_METRICS_TOKEN` (or the API token) unless `ACR_METRICS_PUBLIC=true`. Alert rules are in `deploy/prometheus/acr-alerts.yml`. |
| CT monitoring | Outbound to the Cert Spotter API, with crt.sh as a fallback (unauthenticated, small hourly quota). |
| Discovery scan | Set `ACR_SCAN_ALLOW` to the CIDRs you are allowed to scan, and tell the network/security team **before** you scan (IDS alerts). The default rate is 10 probes per second. |

## 6. Users, RBAC and approvals

- First login: user `admin` (`ACR_ADMIN_USER`). The password is in `<data>/initial_admin_password` (root-readable). Change it.
- For more than one operator: `acr rbac on`, then create users with the roles viewer/operator/approver/admin and assign teams (`acr set-owner`).
- For change control: `acr approvals on`. An operator's Renew now or live deploy then needs a **different** approver (two-person rule),
  and an admin override needs a written reason. Every step is written to the hash-chained audit log. See [RBAC.md](RBAC.md).
- Put the GUI behind TLS with an ACR-issued certificate and set `ACR_SECURE_COOKIES=true`. If you use a reverse proxy, set `ACR_TRUSTED_PROXIES`.

## 7. FIPS / NIST / DISA mode

See [FIPS-NIST.md](FIPS-NIST.md) and [KEY-STORAGE.md](KEY-STORAGE.md). The requirements are:

- **FIPS-validated crypto**: a FIPS-enabled OS (RHEL 9 `fips-mode-setup --enable` + reboot, or Ubuntu Pro FIPS), the
  **distribution's** `python3-cryptography` (not the pip wheel, which bundles its own OpenSSL), and `ACR_FIPS_MODE=require`. ACR then refuses
  to start unless the kernel and OpenSSL report FIPS mode.
- **Keys in hardware**: `ACR_KEY_STORAGE=pkcs11` with a FIPS 140-3 Level 3 HSM, plus `python-pkcs11`, `ACR_PKCS11_LIB/TOKEN/PIN_FILE` and
  `acr keystore-init`. Alternatively, `tpm` (systemd-creds sealed KEK) binds the vault to one host but is not validated crypto.
- Algorithm policy: ECDSA P-256/P-384 or RSA ≥ 3072. RSA-2048 only as a flagged device exception.
- ACR is FIPS-**aligned**, not a validated module. A formal claim rests on the OS module's or the HSM's CMVP certificate.

## 8. Packages

Signed DEB/RPM (GPG) and MSI (Authenticode) build tooling, and how to sign for production, are in [PACKAGING.md](PACKAGING.md).

---

## 9. Pre-flight checklist

| # | Item | Owner | Done? |
|---|---|---|---|
| 1 | ACR server built (OS, 2 vCPU / 2 GB / 10 GB), NTP synced, DNS resolves the device and CDP names | Server team | ☐ |
| 2 | Firewall flows opened per FIREWALL-REQUIREMENTS.md (egress allowlist, device management, GUI from admin subnets) | Network/security | ☐ |
| 3 | ACR installed, web UI on an ACR-issued certificate, initial admin password changed | ACR admin | ☐ |
| 4 | Vault KEK protected (file 0600, HSM or TPM). Backup KEK generated, private key stored off-host, **restore tested** | ACR admin | ☐ |
| 5 | Public Route 53 zone, registrar NS delegation verified, CAA records set | DNS owner | ☐ |
| 6 | IAM: least-privilege policy (§2.2) attached to a role or a dedicated user. Key in the ACR vault, rotation date set, CloudTrail on | Cloud/IAM | ☐ |
| 7 | ACME issuer on **staging**, one cert issued end to end and the TXT cleanup checked. Then production | ACR admin | ☐ |
| 8 | AD CS: Enterprise CA, ACRDevice-style template (Server Auth only, supply in request, Read+Enroll for the enrollment account), Web Enrollment off; if any FortiGate is in FIPS-CC, a policy module (e.g. TameMyCerts) so issued leaves include Basic Constraints CA:FALSE | PKI/AD team | ☐ |
| 9 | CDP/AIA over HTTP, name resolvable from the ACR server and from clients, `certutil -crl` run | PKI/AD team | ☐ |
| 10 | WinRM HTTPS listener (pin recorded), JEA endpoints installed, accounts de-admined after verification, break-glass account vaulted | Windows team | ☐ |
| 11 | Root CA distributed to clients (GPO, Linux trust store, devices' trusted CA store) | Desktop/server teams | ☐ |
| 12 | Device accounts created with the roles in §4 (PAN-OS/Panorama `acr-cert`, F5, IOS XE, FTD, pfSense, VyOS, MikroTik, Linux sudoers, IIS JEA), restricted to ACR's IP, credentials in the ACR vault | Device owners | ☐ |
| 13 | One-time bindings made (management/GlobalProtect profile on PAN-OS, ssl_certificate paths on nginx/Apache, `verify_port` for each binding) | Device owners | ☐ |
| 14 | Dry run (`ACR_DRY_RUN_ONLY=true`) of every target reviewed, then live deploy one target per device type, with rollback tested | ACR admin | ☐ |
| 15 | RBAC + approvals turned on if more than one operator. Approvers assigned per team | ACR admin | ☐ |
| 16 | Monitoring: `/metrics` scraped, alert rules loaded, report sink (git and/or SMTP) tested | Monitoring | ☐ |
| 17 | Discovery scan scope (`ACR_SCAN_ALLOW`) approved by security. CT monitoring watching the public domains | Security | ☐ |
| 18 | FIPS/HSM requirements decided and configured (if regulated) | Security/compliance | ☐ |
| 19 | Change and rollback runbook agreed (`acr rollback <target>`, JEA removal, break-glass use) | Change management | ☐ |
