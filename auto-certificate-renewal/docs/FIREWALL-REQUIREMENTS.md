# Firewall and network access for the ACR server

Every flow ACR needs, split into the public/Internet side and the internal side. Ports are grounded in the code
(`app/adapters/*`, `app/issuers/*`, `app/dns/route53.py`, `app/ct.py`, `app/revocation.py`, `app/discovery.py`). Ports
marked *(default, configurable)* are vendor or ACR defaults that you can change per device (`port`) or per binding
(`verify_port`). All names are placeholders (`example.com`, `acr01`).

Columns: **Src** = source, **Dst** = destination, **Dir** = direction as seen from the ACR server, **Req** = Required, Optional or Conditional.

Some ports people often expect are **not** needed. ACR does not use these, so do not open them for ACR:
RPC/DCOM 135 and dynamic RPC (certreq runs **on** the CA host over WinRM), LDAP 389/636 and Kerberos 88 (WinRM uses NTLM inside TLS),
WinRM HTTP 5985, RESTCONF on IOS XE (ACR uses SSH), the MikroTik API 8728/8729 (ACR uses SSH/SFTP), and **any inbound port from the
Internet**. DNS-01 validation needs no inbound access at all.

---

## 1. Public / Internet side (outbound from ACR)

### 1.1 Certificate authority (ACME)

| Src | Dst | Port/proto | Dir | Req | Feature | Notes |
|---|---|---|---|---|---|---|
| ACR | `acme-staging-v02.api.letsencrypt.org` | 443/tcp | out | Required (setup/tests) | LE staging issuance, revoke | Use it first for every new issuer |
| ACR | `acme-v02.api.letsencrypt.org` | 443/tcp | out | Required (production) | LE issuance, ARI renewal info, revoke | |
| ACR | other ACME CAs (`acme.zerossl.com`, `dv.acme-v02.api.pki.goog`, `api.buypass.com`, `acme.ssl.com`, `acme.digicert.com`, ...) | 443/tcp | out | Conditional | Other public CAs | Only the ones you configure (CA-PROVIDERS.md) |

### 1.2 DNS-01 (Route 53)

| Src | Dst | Port/proto | Dir | Req | Feature | Notes |
|---|---|---|---|---|---|---|
| ACR | `route53.amazonaws.com` | 443/tcp | out | Required for ACME | Create/delete `_acme-challenge` TXT, wait for INSYNC | Global endpoint (us-east-1 signing) |
| ACR | `sts.amazonaws.com` or `sts.<region>.amazonaws.com` | 443/tcp | out | Conditional | Role/OIDC/Roles Anywhere credentials | Not needed with a static IAM user key |
| ACR | `rolesanywhere.<region>.amazonaws.com` | 443/tcp | out | Conditional | IAM Roles Anywhere | Only if used |
| ACR (on EC2) | `169.254.169.254` | 80/tcp | out (link-local) | Conditional | Instance role credentials (IMDSv2) | Only on AWS |
| ACR | public resolvers in `ACR_DNS_CHECK_RESOLVERS` (for example 1.1.1.1, 8.8.8.8) | 53/udp+tcp | out | Optional | Propagation check before ACR tells the CA to validate | Empty by default: ACR relies on Route 53 INSYNC alone |
| CA validators | your Route 53 name servers | 53 | (not via ACR) | n/a | CA reads the TXT record | No inbound rule on your network |

### 1.3 Revocation, CT, chain building

| Src | Dst | Port/proto | Dir | Req | Feature | Notes |
|---|---|---|---|---|---|---|
| ACR | CRL distribution points in issued certificates (Let's Encrypt: `*.c.lencr.org`) | 80/tcp | out | Optional (recommended) | `acr revocation-check` | CRLs are HTTP by design. Let's Encrypt ended OCSP in 2025 |
| ACR | OCSP responders in issued certificates (other public CAs) | 80/tcp | out | Optional | OCSP check | Only for CAs that still run OCSP |
| ACR | AIA CA-issuer URLs (Let's Encrypt: `*.i.lencr.org`) | 80/tcp | out | Conditional | Completing a chain (FTD trusted-CA objects) | Fetched only when the chain is incomplete, up to 3 hops |
| ACR | `api.certspotter.com` | 443/tcp | out | Optional | CT monitoring (`acr ct-check`), primary | Unauthenticated, small hourly quota |
| ACR | `crt.sh` | 443/tcp | out | Optional | CT monitoring fallback | Often overloaded |

### 1.4 Reports, alerts, installs

| Src | Dst | Port/proto | Dir | Req | Feature | Notes |
|---|---|---|---|---|---|---|
| ACR | SMTP relay (`smtp.example.com`) | 587/tcp (STARTTLS) or 465/tcp (TLS) | out | Optional (email is off by default) | Report and alert email | Plaintext 25 is never used by ACR |
| ACR | git remote (`github.com`, or your git server) | 22/tcp (SSH) or 443/tcp (HTTPS) | out | Optional | Git report sink (`ACR_REPORT_GIT_PUSH=true`) | Deploy key with write access to one private repo |
| ACR | `pypi.org`, `files.pythonhosted.org` | 443/tcp | out | Install/upgrade only | pip installs the pinned requirements into the venv | Not needed at runtime. Air-gapped sites vendor wheels |
| ACR | OS repositories (`archive.ubuntu.com`, `security.ubuntu.com`, `dl.rockylinux.org` or mirrors, or your Satellite/Artifactory) | 80/443/tcp | out | Install/patching | Python, openssl, OS updates | |
| ACR | your ACR package repo (apt/yum/MSI host) | 443/tcp | out | Conditional | Signed DEB/RPM/MSI (PACKAGING.md) | |
| Build host | container registry (`docker.io`, `quay.io` or a mirror) | 443/tcp | out | Conditional | Building the container image | Not from the ACR server unless it builds |

### 1.5 Egress allowlist (FQDNs)

Allow these through a proxy or firewall FQDN filter. Keep only the ones for the features you use:

```
# ACME
acme-v02.api.letsencrypt.org
acme-staging-v02.api.letsencrypt.org
# Route 53 / AWS auth
route53.amazonaws.com
sts.amazonaws.com            # only with roles/OIDC (or sts.<region>.amazonaws.com)
# Revocation and chains (HTTP 80)
*.c.lencr.org                # Let's Encrypt CRLs
*.i.lencr.org                # Let's Encrypt AIA issuers
# CT monitoring
api.certspotter.com
crt.sh
# Reports (optional)
smtp.example.com             # your relay, 587/465
github.com                   # or your git server, 22 or 443
# Installs/upgrades only
pypi.org
files.pythonhosted.org
```

Let's Encrypt can change its CRL/AIA host names. Check the URLs in a current certificate with
`openssl x509 -noout -ext crlDistributionPoints,authorityInfoAccess` and allow what you find there.

### 1.6 Proxy support

- The HTTP clients ACR uses read the standard proxy variables `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY`. httpx (device REST APIs,
  CT, CRLs), requests (the ACME client, pywinrm/pypsrp) and boto3 (Route 53) all honour them by default. This is library default behaviour;
  **a proxy was not used in the lab.** Put them in `/etc/acr/acr.env`.
- **Set `NO_PROXY` for every internal range and domain** (for example `NO_PROXY=10.0.0.0/8,192.168.0.0/16,.corp.example.com,localhost`).
  Otherwise device API and WinRM calls are sent to the proxy. SSH-based adapters (paramiko) never use a proxy.
- TLS-inspecting proxies: give ACR the proxy's CA (`ACR_ACME_CA_BUNDLE` for ACME, `AWS_CA_BUNDLE` for boto3, or the system trust
  store). Better, exempt the ACME and AWS hosts from inspection. WinRM certificate pinning and device TLS checks must **not** go through inspection.
- Plain CONNECT proxies need no special handling for 443. HTTP CRL/AIA fetches on port 80 go through the proxy as normal HTTP.

---

## 2. Internal side

### 2.1 ACR → devices (management)

| Src | Dst | Port/proto | Dir | Req | Feature | Notes |
|---|---|---|---|---|---|---|
| ACR | PAN-OS firewall management | 443/tcp *(default, configurable)* | out | Required per device | XML API: import, config, commit, op | Restrict with the device's permitted IPs |
| ACR | Panorama management | 443/tcp *(default, configurable)* | out | Required per device | XML API + template-stack push | Panorama → firewalls uses its own ports (3978), already in place for Panorama |
| ACR | F5 BIG-IP management (self-IP or mgmt port) | 443/tcp *(default, configurable)* | out | Required per device | iControl REST | |
| ACR | Cisco IOS XE | 22/tcp *(default, configurable)* | out | Required per device | SSH CLI (PKCS#12 terminal import) | RESTCONF 443 is **not** used |
| ACR | Cisco FTD (FDM) management | 443/tcp *(default, configurable)* | out | Required per device | FDM REST API + deploy | FMC: not supported yet (would be 443 to the FMC) |
| ACR | pfSense | 443/tcp (GUI transport, default) or 22/tcp (SSH transport) | out | Required per device | PHP certificate functions | Pick one transport |
| ACR | VyOS | 22/tcp *(default, configurable)* | out | Required per device | SSH configure/commit/save | 443 only as a verify port |
| ACR | MikroTik RouterOS | 22/tcp *(default, configurable)* | out | Required per device | SSH + SFTP upload, `/certificate import` | 8729 (api-ssl) only as a verify port if bound |
| ACR | Windows IIS servers | 5986/tcp *(default, configurable)* | out | Required per server | WinRM HTTPS → JEA `ACR.IIS` | Listener certificate is SHA-256 pinned. 5985 is not used |
| ACR | Linux targets (nginx/Apache/PEM files) | 22/tcp *(default, configurable)* | out | Required per host | SSH/SFTP + sudo reload | |
| ACR | FortiGate (live-verified, including FIPS-CC) | 443/tcp *(default, configurable)* | out | Required per device | REST API | API user trusted-host list must include ACR |
| ACR | inferred adapters (vCenter, NetScaler, iDRAC, iLO, ONTAP, Check Point, ...) | 443/tcp, 22/tcp | out | Conditional | See ADAPTERS.md | Untested |
| ACR | Kubernetes API (live-verified, k3s v1.37.3) | 6443/tcp *(default, configurable)* | out | Required per cluster | ServiceAccount token + cluster CA, namespaced Role | The workload's served TLS port (tls_port) is only a verify port |

### 2.2 ACR → served endpoints (post-deploy verification)

| Src | Dst | Port/proto | Dir | Req | Feature | Notes |
|---|---|---|---|---|---|---|
| ACR | each binding's `verify_host:verify_port` (VIPs, management GUIs, web servers, for example 443, 8443, 4443) | tcp as configured | out | Required for verify/rollback | After every deploy ACR does a TLS handshake (with SNI) and compares the served leaf SHA-256. A mismatch triggers rollback | Without this flow deploys cannot be verified |
| ACR | device management port | same as §2.1 | out | Required | Management check after commit | |

### 2.3 ACR → private PKI (AD CS)

| Src | Dst | Port/proto | Dir | Req | Feature | Notes |
|---|---|---|---|---|---|---|
| ACR | CA host (or a host with certreq rights to the CA) | 5986/tcp *(default, configurable)* | out | Required for AD CS (`winrm` transport) | WinRM HTTPS → JEA `ACR.CertReq` (certreq submit/retrieve, revoke) | Pinned listener. certreq talks to the CA **locally** on that host |
| ACR | certsrv web enrollment | 443/tcp | out | Conditional (`web` transport, not recommended) | NTLM/Basic over HTTPS | ESC8 risk: HTTPS + Extended Protection only |
| ACR | PKI HTTP host (`pki.corp.example.com`) | 80/tcp | out | Recommended | CDP/AIA: CRL checks for AD CS certificates | The name must resolve from ACR (REQUIREMENTS §3.4) |
| clients | PKI HTTP host | 80/tcp | (not via ACR) | Recommended | Revocation checks by browsers and devices | |

### 2.4 Infrastructure services

| Src | Dst | Port/proto | Dir | Req | Feature | Notes |
|---|---|---|---|---|---|---|
| ACR | internal DNS resolvers | 53/udp+tcp | out | Required | Device names, CDP names, public API names | The resolver must answer for the AD/PKI zones too (conditional forwarder) |
| ACR | NTP servers | 123/udp | out | Required | Clock sync (ACME, validity, NTLM) | |
| ACR | syslog/SIEM (optional) | 514/udp, 6514/tcp, or your agent | out | Optional | Ship the journal/audit log | ACR itself writes to the journal and its own audit table |
| ACR | backup target (scp/rsync host, object store) | 22/tcp or 443/tcp | out | Recommended | Off-host encrypted backups | ACR writes `.acrbk` files locally. Shipping them is your timer/job |

### 2.5 Inbound to ACR

| Src | Dst | Port/proto | Dir | Req | Feature | Notes |
|---|---|---|---|---|---|---|
| admin/operator subnets | ACR web UI/API | 8443/tcp *(default for the installer and the container image, configurable; compose publishes it on 127.0.0.1 unless `ACR_PUBLISH` is set)* | in | Required | GUI, REST API, approvals | HTTPS only. Use a reverse proxy on 443 if you prefer (`ACR_TRUSTED_PROXIES`) |
| monitoring (Prometheus) | ACR `/metrics` | same port as the GUI | in | Optional | Metrics scrape | Bearer token (`ACR_METRICS_TOKEN`) unless `ACR_METRICS_PUBLIC=true` |
| HA standby ↔ primary | peer `/healthz` | same port | both | Conditional | Active/passive health and role (`ACR_HA_PEER`) | Plus the backup copy job (22/tcp) |
| admin jump hosts | ACR SSH | 22/tcp | in | Recommended | Administration, CLI | |
| Internet | ACR | any | in | **Never** | n/a | DNS-01 needs no inbound access |

### 2.6 Discovery scan (optional)

| Src | Dst | Port/proto | Dir | Req | Feature | Notes |
|---|---|---|---|---|---|---|
| ACR | CIDRs in `ACR_SCAN_ALLOW` only | 443, 8443, 4443, 5986, 636, 993, 995, 465, 3389/tcp (default list, configurable with `--ports`) | out | Optional | `acr scan`: TLS handshake only, finds unknown/expiring certificates | 10 probes/s by default. Tell the security team first (IDS alerts). ACR refuses CIDRs outside the allowlist |

---

## 3. Sample rule set (generic)

Replace the objects with your own. Order: specific allows, then a final deny with logging.

```
# Objects
host   ACR            = 10.10.20.15
net    ADMIN_NETS     = 10.10.0.0/24
host   PROM           = 10.10.30.5
group  PANOS_MGMT     = 10.10.1.1, 10.10.1.2          # firewalls + Panorama
group  F5_MGMT        = 10.10.1.20
group  SSH_DEVICES    = 10.10.1.30-10.10.1.40          # IOS XE, VyOS, MikroTik, Linux targets
group  WINRM_HOSTS    = 10.10.5.10, 10.10.5.11         # CA host, IIS servers
host   PKI_HTTP       = 10.10.5.12                     # pki.corp.example.com
group  VERIFY_TARGETS = 10.10.40.0/24                  # VIPs / served endpoints
group  DNS_NTP        = 10.10.0.53, 10.10.0.123
fqdn   ACME           = acme-v02.api.letsencrypt.org, acme-staging-v02.api.letsencrypt.org
fqdn   AWS            = route53.amazonaws.com, sts.amazonaws.com
fqdn   CRL_AIA        = *.c.lencr.org, *.i.lencr.org
fqdn   CT             = api.certspotter.com, crt.sh
fqdn   PKG            = pypi.org, files.pythonhosted.org    # enable only during installs

# Inbound to ACR
allow  ADMIN_NETS -> ACR          tcp/8443, tcp/22          # GUI/API, admin SSH
allow  PROM       -> ACR          tcp/8443                  # /metrics (token)

# ACR to devices
allow  ACR -> PANOS_MGMT          tcp/443
allow  ACR -> F5_MGMT             tcp/443
allow  ACR -> SSH_DEVICES         tcp/22
allow  ACR -> WINRM_HOSTS         tcp/5986
allow  ACR -> PKI_HTTP            tcp/80
allow  ACR -> VERIFY_TARGETS      tcp/443, tcp/8443         # post-deploy TLS verification
allow  ACR -> DNS_NTP             udp/53, tcp/53, udp/123

# ACR to Internet (via proxy or FQDN filter)
allow  ACR -> ACME, AWS, CT       tcp/443
allow  ACR -> CRL_AIA             tcp/80
allow  ACR -> smtp.example.com    tcp/587                   # optional
allow  ACR -> github.com          tcp/22                    # optional git report sink
allow  ACR -> PKG                 tcp/443                   # temporary, installs/upgrades

# Optional discovery (time-boxed, approved ranges only)
# allow ACR -> SCAN_RANGES        tcp/443,8443,4443,5986,636,993,995,465,3389

deny   any -> ACR                 any   log
deny   ACR -> any                 any   log
```

On the devices, also restrict management to ACR's IP: PAN-OS permitted IPs, the F5 management allow list,
IOS XE `access-class` on the VTY lines, the MikroTik user `address=`, the FortiGate API trusted hosts, and the WinRM firewall rule scoped to ACR.
