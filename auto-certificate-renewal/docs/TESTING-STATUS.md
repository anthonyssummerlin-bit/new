# Testing status

This file is the source of truth for what has been proven, and how. `tests/test_docs.py` fails if an
adapter or issuer exists in the code but is missing here, or if its code status disagrees with this file.

- **Live-verified**: run end to end against real equipment. Device, version and date are listed.
- **Simulated**: covered by unit or integration tests against a simulator or fake. Not run on real equipment.
- **Theory / docs-only**: written from vendor documentation. Not run against anything yet.
- **Inferred / untested**: written from vendor documentation only (see the citations in each adapter and in ADAPTERS.md). Mocked-HTTP unit tests check that ACR sends the documented calls. Never run against a real device.

Lab runs used ACR on the lab Linux server (Ubuntu 24.04, Python 3.12) unless a row says otherwise. Dates are US Central.
Windows packaging was tested on **Windows Server 2025** only; Windows 10/11 desktop installs were not tested.

## 1.0 readiness: advertised vs proven (audit 2026-12-06)

Every feature named in the README was checked against the rows below. What is advertised but not live-proven:

| Advertised | Proof today | Label used in the README / docs |
|---|---|---|
| Unattended scheduled renewal (renew, install, verify with nobody watching) | 24 h soak **PASSED** 2026-12-06 03:08–2026-12-07 03:08 America/Chicago: 12 targets, 56–57 deploy+verify cycles each, 621 issue checks ok, 0 failed, 0 expired deployed certificates. See [Unattended renewal soak](#unattended-renewal-soak) | proven; included in 1.0.0 |
| 12 device kinds marked live-verified | each was deployed, verified and rolled back live (rows below). Soak (all PASS): PA-440, 12.1 PA-VM, FortiGate, IIS, nginx, Apache, F5, C8000V, FTDv, pfSense, VyOS and CHR | live-verified and soak-tested |
| Cisco ACI | APIC simulator only, no leaf switches | "live-verified on the simulator" |
| 15 inferred adapters, 7 inferred issuers, 5 ACME presets | mocked tests only | inferred |
| Linux DEB / RPM packages and the installer script | containers (Ubuntu 24.04, Rocky 8/9) and a user-mode install on the lab server; no packaged install on a real systemd host | simulated (containers) |
| Windows MSI + install.ps1 | live on Windows Server 2025 (install, upgrade in place, purge uninstall) | "tested on Windows Server 2025"; Windows 10/11 not tested |
| `acr update` | live online for DEB and RPM in containers; MSI and source kinds code path only | as rows below |
| Web GUI | TestClient tests and rendered pages; README screenshots are synthetic data | simulated |
| Container image, Podman Quadlet, CI workflow | built and run rootless (image only); Quadlet and CI not run | simulated / theory |
| FIPS provider mode, HA promotion, PAN-OS / BIG-IP / FortiGate HA pairs | unit tests or docs; no FIPS OS or HA pair in the lab | simulated / theory |
| Encryption levels per device | `level-test` live on PAN-OS (11.1, 12.1 FIPS-CC), F5, C8000V, FTDv, pfSense, VyOS, CHR (2026-12-06) | [Encryption levels](#encryption-levels-2026-12-06) |
| MSI Authenticode timestamp | not tested before rc.1 (build host could not reach a TSA) | see Installers |

## Device adapters

| Kind | Status | Device / version | What was proven |
|---|---|---|---|
| panos | Live-verified | PA-440 PAN-OS 11.1.6-h40 (direct); Panorama 11.1.13-h17 → PA-VM via template TPL-LAB-DEVICE / stack TS-LAB-EDGE; **PA-VM PAN-OS 11.1.6-h7 in FIPS-CC mode** (standalone, unlicensed VM) | Import keypair and chain, SSL/TLS profile bind, partial and full commit, template-stack push, read-back, rotation, rollback (a bad max-version was auto-rolled back), LE prod + staging + lab CA + AD CS certificates; **management certificate** (binding `management`) on Panorama itself (11.1.13-h17, commits 353-355), PA-VM via template push (356-361) and PA-440 in-band mgmt (39693-39702), each with live rollback to the exact previous profile/default cert and re-deploy; **multi-profile** `cert-references`: 3 profiles on the old cert swapped, a 4th on another cert untouched, direct (39723) and via template (366/367); **FIPS-CC** (2026-11-30 23:50 – 12-01 00:40 CST, see the FIPS-CC section below); **GlobalProtect** 2026-12-01 00:53-01:40 CST on the FIPS-CC PA-VM and the PA-440: `certificate-profile` new + rotate (expiring CA replaced, exact rollback), `gp-portal` new ACR profile + renew + rollback, `gp-gateway` rotate inside the existing profile + renew + rollback; the same GP bindings via **Panorama template push** to the PA-VM (01:44-02:10 CST) ([PLACEMENT.md](PLACEMENT.md#globalprotect-live-run-2026-12-01)) |
| f5 | Live-verified | BIG-IP 17.1.2.2 | `server-ssl` binding **tested live** 2026-12-01 08:50-09:01 CST: new profile (LE staging) deploy/rollback (deleted)/deploy/renew/rollback; rotate of a pre-existing profile on `default.crt`/`default.key` (lab CA) deploy/rollback/deploy/renew/rollback; first rollback to the built-in pair failed (key was sent as `default.crt`) and passed after the snapshot fix; cert/key upload, client-ssl profile, rotation v2 → v3, keep=2 cleanup, config save, inventory with subject/expiry/SAN; **multi-VIP** `cert-references`: 3 test VIPs, a client-ssl profile shared by 2 VIPs, SNI default + a second SNI profile on another cert (left untouched); `openssl s_client` per VIP shows the new leaf; VIP discovery (VS, partition, destination, description, client/server-ssl, cert, expiry, SNI). `httpd` / `management` binding **tested live** 2026-12-01 1:13–1:14 PM CST: deploy, rollback to the previous wildcard, redeploy, renew-now; TLS serial verified each step; renewed lab-CA cert for F5.example.com left in place; SSH preserved; auto-rollback if 443 does not present the new leaf. |
| cisco-iosxe | Live-verified | C8000V IOS XE 17.18.05 | PKCS#12 terminal import (RSA-3072), `ip http secure-trustpoint`, TLS verify, write memory. ECDSA PKCS#12 is rejected by this IOS XE build. |
| ftd | Live-verified | FTD 7.4.2-172 (FDM) | internal cert, trusted CA objects (chain finished through AIA), mgmt web UI cert + trustChain, deploy, tolerates the web restart, TLS verify |
| pfsense | Live-verified | pfSense 2.9.2-RELEASE | cert import, webGUI cert switch (old one kept for rollback), TLS verify after the GUI restart |
| vyos | Live-verified | VyOS 2026.11.26 rolling | pki cert, `service https certificates`, TLS verify |
| mikrotik | Live-verified | CHR RouterOS 7.24.7 | import + chain, www-ssl certificate set. No TLS check because www-ssl stays disabled in the lab. |
| iis | Live-verified | Windows Server 2025, IIS 10.0 (workgroup, then DC) | WinRM HTTPS with a pinned listener, PFX import to LocalMachine\My, HTTP.sys SNI binding, 2 renewals, cleanup, TLS verify; 3rd renew-now 03:36 CST: served SHA-256 4fae7694… → 38b5b5c5… (= DB version 23), HTTPS 200 |
| nginx | Live-verified | nginx on Ubuntu 24.04 (lab-acr :9443) | PEM files over SSH, `nginx -t` + reload, renewal, TLS verify |
| apache | Live-verified | Apache 2.4 on Ubuntu 24.04 (lab-acr :9444) | PEM files over SSH, `apachectl configtest` + reload, renewal, TLS verify |
| ssh-files | Live-verified | Ubuntu 24.04 | the base of nginx/apache |
| fortigate | Live-verified | FortiGate 61E FortiOS 7.4.9 (FIPS-CC mode on, HA a-p with one member), REST API user with the least-privilege profile in REQUIREMENTS §4.11, 2026-11-30 16:22-16:32 CST | Lab CA certificate (EC P-256): CA imported first (FIPS-CC), PKCS#12 import, download read-back SHA = DB; **ssl-ssh-profile** `acr-test-profile` (ACR-created by cloning deep-inspection, replace mode, used by no policy): bind, API read-back, `renew-now` v39 → v40 rebind with v39 kept and v38 cleaned up, `acr rollback` to v39, forced verify failure (verify_port pointed at a listener serving another cert) auto-rolled back to v39; **admin-gui** (`admin-server-cert`): bind, HTTPS restart survived, TLS handshake on 192.0.2.2:443 = DB SHA (e5941a93…), in-band mgmt checked from 192.0.2.0/24, `acr rollback` restored the original certificate (served SHA equal to the one recorded before the test); inventory marks admin-gui / sslvpn / profile usage; HA primary check. An AD CS certificate from the ACRDevice template was first refused **before any change** (FIPS-CC needs Basic Constraints; the default AD CS policy module omits it). After installing TameMyCerts to add CA:FALSE on ACRDevice, 2026-11-30 17:40-17:42 CST: `acr issue` of fgt-adcs produced version 41 (RSA-3072/SHA-384, BC CA:FALSE non-critical, SHA-256 daf32a39…); **ssl-ssh-profile** `acr-test-profile`: CA imported first, PKCS#12 import, read-back SHA = DB, bind v41 (was lab-ca v39), `renew-now` issued v42 (SHA-256 0eec529b…, also BC CA:FALSE) and rebound, `acr rollback` restored v41, mgmt 192.0.2.2:443 stayed up; **admin-gui**: bound v42, TLS handshake SHA-256 0eec529b… = DB v42, in-band mgmt checked, `acr rollback` restored the original wildcard (served SHA-256 31880600…, same as recorded before the test). **SSL VPN** (`sslvpn`, lab-only listener, disabled), 2026-12-01 01:44 CST: deploy, rollback, deploy, renew-now, rollback; read-back each step. Only the test profile remains auto-renewing. **Let's Encrypt on FIPS-CC**, 2026-12-01 00:15-00:27 CST (same code as the PAN-OS FIPS run): staging ECDSA P-256 with `extra_ca_pem` = "(STAGING) Pretend Pear X1": CA chain first, PKCS#12 import, `ssl-ssh-profile` bind v50, `renew-now` v51, `acr rollback`; AD CS `renew-now` v52 + rollback re-run; **production** (1 cert, `extra_ca_pem` = ISRG Root X1) v55 bound to `acr-test-profile` and left there. **user-peer** (PKI user CA), 2026-12-01 01:32 CST: new `acr-lab-peer` + rollback (deleted) + redeploy; rotate `lab-pki-peer` Fortinet_CA → AD CS CA + rollback + redeploy ([PLACEMENT.md](PLACEMENT.md)). |
| cisco-asa | Inferred / untested | none | `crypto ca import pkcs12`, `ssl trust-point` |
| junos-srx | Inferred / untested | none | `request security pki local-certificate load`, web-management, `commit confirmed` |
| aruba-cx | Inferred / untested | none | AOS-CX REST certificates + certificate_associations |
| netscaler | Inferred / untested | none | NITRO systemfile, sslcertkey add/update, vserver binding, save (mock-tested) |
| cisco-aci | Live-verified | APIC simulator 6.2(3g), single controller, no leaf switches | `https-keyring` **tested live** 2026-12-01 1:21–1:23 PM CST (lab CA RSA-4096 v73) and 1:30–2:21 PM CST: failure-safety (expired, wrong/incomplete chain, foreign/default key ring, RSA-3072) refused or rolled back with the old leaf still serving; `ca-trust` new/rotate/rollback; `cert-auth-ca` deploy/rotate/rollback (and enable-then-rollback of `clientCertAuthState`); `user-cert` self-signed new/rotate/rollback, CA-signed refused (APIC does not support third-party-signed `aaaUserCert`); signature-auth login format not verified (HTTP 403). AD CS RSA-4096 deploy/rollback/redeploy/renew-now (v74/v76). Let's Encrypt staging (Route 53 DNS-01): RSA-4096 deploy/rollback/redeploy/renew with `extra_ca_pem` = (STAGING) Pretend Pear X1 (v77/v78); ACME chains without a self-signed root fail `pkiTP` import. ECDSA P-256 deploy PASS after mapping `eccCurve` to `prime256v1` (with `extra_ca_pem`); HTTPS then restored to AD CS v76, left in place. Also: 8-key-ring / 16-trustpoint prune, `aaaLogin` retry on 404/5xx, `rsclientCertCA` + `tDn`. Hardware fabrics with leaf switches were not tested. |
| checkpoint | Inferred / untested | none | Mgmt API add/set-server-certificate, publish, install-policy (mock-tested) |
| strata-cloud-manager | Inferred / untested | none | OAuth2 TSG token, certificates:import, candidate push (mock-tested) |
| fortimanager | Inferred / untested | none | JSON-RPC device-DB certificate + install/device |
| vcenter | Inferred / untested | none | PUT /api/vcenter/certificate-management/vcenter/tls (mock-tested) |
| esxi | Inferred / untested | none | rui.crt/rui.key over SSH + hostd/rhttpproxy restart |
| netapp-ontap | Inferred / untested | none | POST security/certificates, PATCH cluster/svm certificate (mock-tested) |
| idrac | Inferred / untested | none | Redfish ImportSSLCertificate (PKCS#12) + iDRACReset |
| ilo | Inferred / untested | none | Redfish GenerateCSR / ImportCertificate (device-held key; not wired into the scheduler) |
| kubernetes | Live-verified | Fedora-45-test 198.51.100.197, k3s v1.37.3+k3s1 (single node, Traefik off), 2026-12-12 | kubernetes.io/tls Secret via ServiceAccount token + cluster CA (`ca_pem`), nginx test workload on hostPort 9446, namespaced Role (create; get/update/delete only on the named Secret). 31/31 live checks in one clean run (scripts/k8s_lab.sh + scripts/k8s_livecheck.py): preflight with verified API TLS; missing/wrong CA and bogus token refused; update of a labelled placeholder to RSA-3072 (served on 9446 in ~60 s, same pod UID); renew to ECDSA P-384 (~80 s); labels, annotations and ownerReferences preserved; update-rollback served v1 again; bound_ok mismatch and no-port read-back; first-create served in ~80 s and its rollback deleted the ACR-created Secret and refused to delete one changed since; RBAC returned 403 for other Secrets, another namespace, create elsewhere, list and pods. k3s fully removed afterwards. Not exercised: EKS/AKS/GKE, ingress-nginx/Gateway API reload, cert-manager coexistence, multi-node, NetworkPolicy. |
| haproxy | Live-verified | lab-acr 198.51.100.236, HAProxy 2.8.30-0ubuntu0.24.04.2, 2026-12-06 11:22-11:24 AM CST | combined PEM over SSH (`files`), `pem_path=/etc/haproxy/certs/acr.pem`, HTTPS :9447, distro `haproxy.service`. Lab CA: preflight, deploy RSA-2048 (flagged key exception, served SHA-256 c135c536…), renew/rotate to a new RSA-2048 leaf (9c33e0d1…), deploy RSA-3072 (1236a765…), forced verify failure (binding port pointed at nginx :9443) auto-rolled back to 1236a765…, ECDSA P-256 (863dcfd5…), ECDSA P-384 (09f475f8…). PEM left mode 600 root:root. `acr-soak`, nginx :9443, Apache :9444, lab-gui :8443 and acr-tomcat :9445 stayed active. Runtime API (`set ssl cert` / `commit ssl cert`) and crt-list/SNI not exercised. Inventory initially returned empty because it inherited `cert_path`/`fullchain_path` only; `inventory()` now reads `pem_path`. |
| tomcat | Live-verified | lab-acr 198.51.100.236, Apache Tomcat 10.1.62, OpenJDK 21 (build 21.0.13+1), 2026-12-06 10:57-10:59 AM CST | PKCS#12 keystore over SSH (`files`), `file_owner=tomcatacr`, alias `acr`, HTTPS :9445, systemd unit `acr-tomcat`. Lab CA: preflight, deploy RSA-3072 (served SHA-256 8de405ef…), renew/rotate to a new RSA-3072 leaf (63a902c6…), forced verify failure (binding port pointed at nginx :9443) auto-rolled back to 63a902c6…, ECDSA P-384 (82c053b4…), ECDSA P-521/secp521r1 (6720cb30…, Java/Tomcat served it; Chrome/Edge still reject P-521). Keystore left mode 600 tomcatacr:tomcatacr. `acr-soak`, nginx :9443, Apache :9444 and lab-gui :8443 stayed active. JMX reloadSslHostConfigs and `legacy_p12` not exercised (modern PKCS#12 accepted). |
| unifi | Simulated | none | file layout only |
| acr-self | Live-verified | Throwaway ACR on a Linux server under the hardened systemd unit (2026-12-06): local CA, Let's Encrypt staging DNS-01 through the page, PFX import, CSR with an outside CA, scheduler auto-renew with 6-minute certs (two renewals), forced bad cert rolled back, damaged key restored at start, manual rollback. Browsers were not used; curl and openssl checked the served certificate | ACR's own web UI certificate (built in); [WEB-CERTIFICATE.md](WEB-CERTIFICATE.md) |
| simulated | Simulated | none | the test double used by the unit tests |

## Issuers

| Kind | Status | Evidence |
|---|---|---|
| acme (Let's Encrypt) | Live-verified | Route 53 DNS-01 and Cloudflare DNS-01 (both staging and production). Earlier: staging 10 names; production 3 certs (pa440.lab.example.com; 2026-12-01 pa156 and fgt) plus 2026-12-06 Cloudflare production ECDSA P-256 to PA-VM 12.1.9 FIPS-CC (`acr-cf-test`). **2026-12-07 max-encryption run:** every key type Let's Encrypt allows (RSA-2048/3072/4096, ECDSA P-256/P-384) plus the `shortlived` profile (160 hours, no Subject CN) on both providers; production P-384 classic (90 days) and `shortlived` on both Route 53 (`example.com`) and Cloudflare (`example.net`). Let's Encrypt refused ECDSA P-521 (`badCSR`: "ECDSA curve P-521 not allowed"). Deployed to throwaway non-management objects; TLS checked from the operator PC. See [Let's Encrypt max-encryption run (2026-12-07)](#lets-encrypt-max-encryption-run-2026-12-07). ARI windows recorded. Also the Pebble integration test. |
| adcs (transport winrm) | Live-verified | Windows Server 2025 Enterprise Root CA, template ACRDevice, `certreq` over pinned WinRM / JEA `ACR.CertReq` as non-admin `svc-acr-cert`. Issued pa440.ad.example.com (RSA-3072/SHA-384) and deployed to PA-440 profile acr-test-adcs (commit 39432). 2026-11-30 17:38-17:42 CST: TameMyCerts policy module adds Basic Constraints CA:FALSE on ACRDevice (default Microsoft module cannot); `acr issue` fgt-adcs versions 41 and 42 imported on a FIPS-CC FortiGate 61E (see fortigate row). |
| adcs (transport web) | Theory / docs-only | certsrv web enrollment. Web Enrollment is not installed in the lab (ESC8). |
| acme presets (zerossl, google, buypass, sslcom, digicert) | Theory / docs-only | Directory URLs from vendor docs; EAB required check is unit-tested. Not contacted. |
| vault-pki, aws-pca, ejbca, keyfactor, digicert, sectigo, venafi-tpp | Inferred / untested | Mocked API tests only (tests/test_inferred_issuers.py); see docs/CA-PROVIDERS.md |
| opensslca | Live-verified | Unit tests (local mode, profile/level mapping, unsafe-setting refusal, WinRM upload chunking). Live 2026-12-06: pinned WinRM HTTPS to Windows Server 2025 / OpenSSL 3.5.9 tiered CA; issued all eight `level-test` levels including ML-DSA-65/87, and signed IKE CSRs (ECDSA P-384 and ML-DSA-87, `openssl verify` OK). See [Encryption levels](#encryption-levels-2026-12-06). |
| localca | Simulated | lab test CA used by the unit tests and early device runs; 1.0.0-rc.1 adds a `minutes` setting, used for the 45-minute certificates of the [unattended renewal soak](#unattended-renewal-soak) |

## Platform features

| Feature | Status | Evidence |
|---|---|---|
| Scheduling: renew-before / ARI / windows / issue-early / deploy deferral | Simulated + live read-only | unit tests; `acr schedule` over the 18 live bindings |
| Groups, precedence, conflict merge | Simulated | unit tests |
| Exposure suggestion (public DNS) | Live read-only | `refresh-exposure` against 1.1.1.1/8.8.8.8 for the lab names (all private → internal) |
| Renew now (GUI / API / CLI, confirm + audit) | Simulated | web and service tests |
| Hash-chained audit log | Simulated | unit tests; `audit-verify` on the lab DB |
| AES-256-GCM vault | Simulated | unit tests; holds the lab credentials |
| FIPS provider mode | Theory / docs-only | the self-test runs at start-up; not run on a FIPS-enabled OS yet |
| Web UI | Simulated | TestClient tests; not yet used in a browser on lab-acr |
| Redesigned web app (hierarchy, filters, wizards, expiring report, crypto-mode badge, Settings) | Simulated (branch `gui-redesign`) | `tests/test_gui_redesign.py` (13 tests), `tests/test_exports.py` (16), `tests/test_connections_dns.py` (20); full suite 388 passed, 2 skipped on the merged branch; headless Chrome walk-through of every page and wizard step on a box-local demo with synthetic data, no JS errors (2026-12-06); not deployed to the lab server |
| Settings > Test buttons | Simulated / partial | lab CA check and closed-port DNS failure in tests; Route 53 Test reached AWS with fake keys and showed the friendly "refused the login" message; Route 53 role-assume, AD CS ping and the inferred CAs not run live from the GUI |
| Wide tables (no sideways scrolling) and CSV / Excel exports | Simulated | `tests/test_exports.py` (16 tests: every list as CSV and real .xlsx, frozen header, autofilter, date cells, formula-injection guard, filters and columns honoured, no secret columns); headless Chrome at 1280 and 1440 px measured no table overflow on devices, certificates, bindings, audit, expiring and both detail pages (2026-12-06) |
| Device connection methods (API / SSH / WinRM, save and test each) | Simulated | `tests/test_connections_dns.py`: merge / clear / write-only / audit-by-field-name, per-method test route, wizard method map; screenshots on the synthetic demo. Not run against a real device from the GUI |
| Retrieve API token: PAN-OS keygen | **Live (request) + simulated (GUI)** | 2026-12-06 ~11:40 AM CST: the same `POST /api/ type=keygen` request ACR sends, run from the lab PC against the standalone **PA-VM 12.1.9 (FIPS-CC)** at 203.0.113.254: HTTP 200, 164-character key returned (key not printed or kept); wrong password returned `403 API Error: Invalid Credential`, which the unit test replays and ACR shows as "The firewall refused the login: API Error: Invalid Credential…". The box cannot reach that VLAN, so the GUI button itself was tested against mocked answers only |
| Retrieve API token: FortiGate (`execute api-user generate-key` over SSH) | Theory / docs-only | built from Fortinet docs; **not run**: the FortiGate 61E is in the unattended soak until Mon Dec 7 03:08 CST and generating a key would replace the soak's key |
| Retrieve API token: F5 / FTD (login test only, tokens expire) | Simulated | mocked `authn/login` and FDM token answers; earlier live logins with the stored accounts (adapter rows above) |
| Bring-your-own API account guides | Partly lab-tested | PAN-OS, FortiGate, F5 guides follow the lab-tested VENDOR-API-SETUP.md roles; the others are built from public vendor docs and say so in the guide |
| DNS provider guides | Mixed | Route 53 IAM policy matches the policy used live. Cloudflare token steps (Create Custom Token, Start with a Zone policy, DNS Edit + Zone Read on one zone, short expiry for tests) match the 2026-12-06 live run. Azure DNS, Google Cloud DNS, DigitalOcean, GoDaddy, Namecheap, Akamai, NS1, Oracle, Hurricane Electric, RFC 2136 and acme-dns are still built from public docs and marked "not lab-verified" |
| DNS accounts: Cloudflare | Live-verified 2026-12-06 6:20–6:23 PM CST | Real Cloudflare zone, scoped API token (Create Custom Token, Start with a Zone policy, DNS: Edit + Zone: Read on one zone). Production Let's Encrypt DNS-01 for a test hostname (ECDSA P-256 / SHA-256) issued in 14.8 s; `_acme-challenge` TXT created, seen, and removed; no CAA or other zone records added (12 records before and after). Deployed to standalone PA-VM PAN-OS 12.1.9 FIPS-CC at 203.0.113.254 as a new unreferenced SSL/TLS profile `acr-cf-test` (object `acr-acr-cf-test-20261207-v79`, SHA-256 e4f46c43ebdaa31d… matching ACR version 79, issuer YE1, expires 2027-03-06). Commit job 110 OK; management stayed on profile T100-MGMT; soak objects `acr-soak-profile` / `acr-soak-pa121-20261206-v388` were not touched. Also covered by mocked API tests (`httpx.MockTransport`): token verify, zone, name servers, add-only CAA merge, TXT set/clear. |
| DNS accounts: RFC 2136 / TSIG, acme-dns | Theory / untested | code paths written with dnspython / the acme-dns API; no server in the lab; marked *untested* in the GUI |
| Guide-only DNS providers (Azure, GCP, DigitalOcean, GoDaddy, Namecheap, Akamai, NS1, Oracle, Hurricane Electric, other) | Docs-only | no connector: a guide page plus the acme-dns CNAME delegation path or copy-paste records |
| Domains & readiness (CAA / NS / test TXT / CNAME) and "Add required records" | **Live (Route 53)** | 2026-12-06 ~10:50–11:40 AM CST on a test name under `lab.example.com` (zone in Route 53): CAA tree climb (no CAA at the apex or parents), NS match (4 awsdns servers), test TXT `_acme-challenge.acr-check-<random>` created, seen through DNS-over-HTTPS after ~30–36 s and deleted. **GUI run** on a box-local instance: seeded `0 issue "pki.goog"` on `caa-test.lab.example.com`, the check failed and proposed `0 issue "letsencrypt.org"`, **Add required records → Yes** added it next to the existing value (nothing removed), the recheck said *ready*, audit has `dns.readiness` and `dns.fix`. Afterwards the test CAA set was deleted, no `acr-check` records were left, and the apex CAA was never touched (still empty). The box intercepts port-53 DNS, so these runs used `ACR_DNS_DOH=https://dns.google/resolve`; querying each authoritative server directly (the default) is covered by unit tests only |
| Public vs internal names (badge, filter, export column, public CA refused for internal names) | Simulated | `tests/test_connections_dns.py` (name rules, wizard refusal, filter, CSV); screenshots on the synthetic demo |
| Integrations merged into the redesign (Settings section, revocation badge, monitoring hooks) | Simulated | clean merge of `acr-integrations` 04eeed1; integration tests run green on the merged branch; page screenshot on the synthetic demo |
| Crypto-mode detection | Simulated | PAN-OS / FortiOS preflight parse the mode (unit tests against faked device answers); badge and override in web tests; not re-run against the FIPS-CC lab devices since the change |

## Installers

| Installer | Status | Evidence |
|---|---|---|
| Linux `deploy/linux/install.sh`: Ubuntu 24.04 | Simulated | Rootless Podman container on the build box (not lab-acr): system install, CLI, HTTPS /healthz, file modes (data 700, DB 600), idempotent re-run, uninstall --purge |
| Linux installer: Rocky Linux 8 and 9 (RHEL 8+/9) | Simulated | Same container test. RHEL 8 path installs python3.11 with dnf. systemd itself not exercised in the container. |
| Linux RPM on Fedora 45 (real systemd host) | Live-verified | 2026-12-07, Fedora 45 Server (kernel 7.3, systemd 262, SELinux enforcing, firewalld, system Python 3.15.2). Signed acr-v1.0.0-rc.4 and acr-v1.0.0 RPMs: SHA256SUMS OK, GPG OK, `rpmkeys -Kv` header + payload signatures OK (release key 9081…7DFA). `dnf install` rc.4: service enabled, runs as `acr`, HTTPS /healthz rc.4, admin login with the generated password. GUI Check for updates found 1.0.0; Download and verify OK (signature acr-release-2026-1). GUI Install 1.0.0 first failed its health check and rolled back (helper health URL was http on an HTTPS server; fixed, see Changelog Unreleased). After the fix: GUI Install rc.4 → 1.0.0 `updated` in 9 s. `dnf remove` kept data (DB and master.key unchanged); reinstall kept data and login. firewalld blocks 8443/tcp from other machines (installer now prints how to open it). 0 SELinux AVCs. dnf5 prints "skipped OpenPGP checks" for local RPM files; verify with `rpmkeys -Kv` first. |
| Linux installer on Rocky Linux 9.9 (real systemd host) | Live-verified | 2026-12-12, minimal Rocky Linux 9.9 VM (SELinux enforcing, firewalld, system Python 3.9): `deploy/linux/install.sh` picked python3.12, service active as non-root `acr`, HTTPS /healthz 200 on a custom port, 0 SELinux AVC denials. `--uninstall --purge` left the `acr` user behind (fixed in 1.0.2: now removed); after the fix the host was back to its baseline (no user, unit, files or listener). |
| Linux installer on Rocky Linux 10.3 (real systemd host) | Live-verified | 2026-12-12, minimal Rocky Linux 10.3 VM (SELinux enforcing, firewalld): same checks as Rocky 9.9, all passed, 0 AVC denials, clean purge. |
| Rootless Podman on Rocky Linux 9.9 and 10.3 | Live-verified | 2026-12-12: Podman 5.8 (Rocky 9) and 6.1 (Rocky 10), SELinux enforcing. `podman build` + run as uid 10001 with a `:Z` data volume, read-only rootfs and `--cap-drop ALL`; /healthz 200; 0 AVC denials; container, image and volume removed afterwards. |
| Podman 6 container on Fedora 45 | Live-verified | 2026-12-07: `podman build` + run as uid 10001, HTTP /healthz 1.0.0 on 127.0.0.1:18443. Podman OCI build drops HEALTHCHECK (documented). |
| Linux installer: user-mode (no root) | Live-verified | lab-acr Ubuntu 24.04, Python 3.12: throwaway ~/acr-install-test, HTTPS /healthz 200 on 127.0.0.1:18443, v0.2.0 shown; rendered unit scores 1.7 OK in `systemd-analyze security`; removed afterwards. No Docker on lab-acr. |
| Container image (Dockerfile / compose) | Simulated | Rootless Podman 5.4 build + run on the build box: uid 10001, /healthz 200. Docker not run (it must not touch lab-acr iptables). |
| Podman Quadlet `deploy/podman/acr.container` | Theory / docs-only | Not loaded by systemd yet |
| Windows `deploy/windows/install.ps1` | Live-verified | 2026-12-05, Windows Server 2025 Datacenter Evaluation 26100 (workgroup lab server, Python 3.12.10 for all users, installed for the test and removed after). Run from the MSI tree, elevated: venv + pip, data ACL, self-signed web cert, scheduled task as LOCAL SERVICE, firewall rule; `/healthz` and `/api/version` 200 with version, build date, git SHA; login page shows version, build date and "Get the latest version". 0.3.0-beta.7 aborted on hosts without git (fixed in beta.8). `-Uninstall -Purge` removed task, process, firewall rule, code and data. |
| DEB package + signed apt repo (`packaging/build-linux.sh`) | Simulated | Ubuntu 24.04 container 2026-11-30 08:53 CST: apt verified the lab-GPG-signed flat repo `InRelease`, installed `auto-certificate-renewal` 0.2.0 (postinst ran install.sh: user, venv, TLS, build.env sha), `acr --help` OK, remove kept /var/lib/acr + /etc/acr. Negative: unknown key -> NO_PUBKEY, tampered Packages -> hash mismatch. Not installed on lab-acr |
| RPM package (`packaging/build-linux.sh`) | Simulated | Rocky 9 container: `rpm -K` digests+signatures OK with the lab key, tampered copy NOT OK; `dnf install` with localpkg_gpgcheck=1 pulled python3.12, ran install.sh (data 0700 acr, acr.env 0640); remove kept data |
| MSI (`packaging/build-msi.sh`, wixl + osslsigncode) | Live-verified | 2026-12-05 same Windows Server 2025 host. Released signed 0.3.0-beta.7 MSI: SHA256SUMS + GPG OK, `Get-AuthenticodeSignature` signer SHA-256 89:85:00:BC…B3:DF (self-signed: UnknownError, as documented; no timestamp), `msiexec /i /qn` exit 0 (84 files, ARP 0.3.0). Bugs found: install.ps1 needed git; `msiexec /x` left the task running, the firewall rule, `C:\Program Files\ACR` and data; same-version betas installed side by side. 0.3.0-beta.8 test build (release cert): beta.7 -> beta.8 replaced in place (one ARP entry, comments show full version/build, link to network-tools), install.ps1 OK, localca issuance OK (`--settings @file.json`), `msiexec /x PURGE=1` ran AcrUninstallPurge and left nothing (no dirs, task, firewall rule, registry, ARP); `msiexec /x` without PURGE kept only `C:\ProgramData\ACR`. Timestamping not tested (build host egress blocks HTTP TSAs). |

## PAN-OS FIPS-CC run (PA-VM 11.1.6-h7, standalone) and FIPS vs normal comparison

ACR d532770+ on the lab ACR server. Times US Central.

| Step | FIPS-CC PA-VM 11.1.6-h7 | Normal mode (same code, regression) |
|---|---|---|
| Preflight | `fips_cc: true` from `show system info` operational-mode | PA-440 and Panorama `fips_cc: false` |
| AD CS (ACRDevice, RSA-3072/SHA-384) | v43: root `ACR Lab Root CA` imported first, leaf as PEM + encrypted PKCS#8, read-back SHA = DB, new profile `acr-test-fips`, commit OK, mgmt OK; `renew-now` v44 rebound; `acr rollback` to v43 | PA-440 `renew-now` t18 (acr-test-adcs) v48 PKCS#12 + rollback OK |
| Let's Encrypt staging (ECDSA P-256) | First deploy **refused by PAN-OS**: "Certificate chain cannot be validated, required CAs not found" (chain ends in a cross-signed cert; root "(STAGING) Pretend Pear X1" missing); auto-rolled back, nothing bound. With `extra_ca_pem` = that root: v45 imported (4 CAs root first), profile `acr-test-fips-le`, commit OK; `renew-now` v46 (different intermediate, imported automatically); rollback to v45 | Panorama → PA-VM template push `renew-now` t5 v49 + rollback (commit 370, push 371) OK |
| Let's Encrypt production (1 cert) | `extra_ca_pem` = ISRG Root X1: v47 imported (ISRG Root X1, X2 cross, Root YE, YE2), profile `acr-test-fips-prod`, commit OK | PA-440 production cert (earlier run) |
| Least-privilege admin | role `acr-cert` (XML API config/op/commit/import only) + admin `acr-cert`; keygen by POST; ACR ran renew/rollback with this key; `type=export`, `log`, `report` refused with HTTP 403 | firewall role was not separately tested in normal mode |
| PKCS#12 forced (`import_format: pkcs12`) | **refused by PAN-OS**: "upload -> keypair -> format 'pkcs12' is not an allowed keyword"; deploy auto-rolled back, nothing changed. Confirms PEM + encrypted PKCS#8 is the only key import in FIPS-CC | PKCS#12 (default) |
| Rollback after a renew that followed a rollback | first try failed: post-deploy cleanup had deleted the rollback target (v43). Fixed in ACR (cleanup never deletes the object the deploy replaced, unit test); re-run: `acr rollback` v54 → v53 OK as `acr-cert` | same code path |

Management GUI certificate on the FIPS-CC PA-VM was never changed (served SHA-256 31880600… before and after).

## "Add new" path (device with no ACR certificate or binding yet)

Full new-vs-rotate matrix for every binding: [PLACEMENT.md](PLACEMENT.md).

| Kind | How ACR adds a new binding | Live evidence | Unit test |
|---|---|---|---|
| PAN-OS (panos) | imports keypair + intermediates; `create: true` makes the SSL/TLS service profile; `management` also sets the management reference | Panorama had no profile and no mgmt reference (default cert): created and bound live; PA-440 acr-test-profile / acr-mp-1 created | test_panos_mgmt (add new → rollback to default), test_multi_refs (no create flag → clear error) |
| F5 (f5) | installs cert/key/chain; `create: true` makes a client-ssl profile from /Common/clientssl | acr-test-clientssl and acr-test-vip-ssl-a created live | test_multi_refs::test_f5_add_new_creates_profile_when_missing |
| IOS XE, FTD, pfsense, vyos, mikrotik, iis | always create a new object (trustpoint / internal cert / cert entry / pki cert / certificate / store cert) and set the service reference | every live deploy started from a device with no ACR certificate | test_adapters plan tests |
| nginx / Apache / SSH files | stage files, back up an existing file only if it exists | first deploy on lab-acr wrote new files | test_adapters |

## Manual export fallback

| Feature | Status | Evidence |
|---|---|---|
| Export PEM cert / chain / full chain / DER; encrypted PEM key; PKCS#12 (AES-256-CBC, PBKDF2-SHA256, SHA-256 MAC); Java PKCS#12 (alias acr); zip bundle with README | Live-verified (PEM chain, full chain, PKCS#12); other formats simulated | tests/test_export.py + LIVE 2026-11-30 07:53 CST on lab-acr (deployed 0b0d24d): cert pa440-adcs v21 exported pem-chain (1 cert) + fullchain (2 certs, `openssl verify` OK, fp f39288f8… = DB) + PKCS#12 (PBES2/PBKDF2/AES-256-CBC, 100k iter, SHA-256 MAC; key matches cert); short password refused; files 0600 then shredded; audit cert.exported / cert.key_exported recorded. GUI on a temporary local uvicorn: login, cert page link, export page, fullchain download, /api/export/instructions all 200. |
| Legacy PKCS#12 (3DES/SHA-1) | Simulated | allowed only with an explicit flag + warning header; refused in FIPS-strict |
| Key export policy: admin (or approver via key_export_role), 12+ char password, key_export=deny, FIPS-strict block (allow-fips to permit), audit cert.key_exported | Live-verified (admin CLI, password length, audit); deny/FIPS simulated | tests/test_export.py::test_key_export_policy |
| Server-side CSR + import signed; device CSR signing with name and key-type checks | Simulated | tests/test_export.py |
| GUI (/certs/{id}/export), API (/api/certs/{id}/export, csr, import-signed, sign-csr), CLI (export, generate-csr, import-signed, sign-csr) | Live-verified | test_web_export + live GUI/CLI check on lab-acr (see above) |
| **Export all keys** (`acr export-all`, GUI, `POST /api/export-all`) | Simulated + live smoke 2026-12-06 ~4:00 AM CST | tests/test_export_all.py (password and X25519-pubkey modes round-trip, wrong password or key refused, `key_export=deny` / FIPS-strict / operator role enforced, audit `certs.keys_exported` with count and mode and no secrets, no plaintext key bytes in the archive, CLI 0600 output, GUI download). Live smoke on a throwaway instance on the lab Linux server (`~/acr-export-smoke`, port 18447, scheduler off): two lab-CA certs (ECDSA P-256 and RSA-3072) plus one never-issued cert; password mode decrypted and both PFX opened; wrong password refused; public-key mode via `acr backup-keygen` decrypted with the private key; two audit rows; GUI POST downloaded an ACREX1 file; secrets shredded afterwards. The 24 h soak instance, its service and its profiles were not touched (`acr-soak` still active). |
| Per-vendor upload instructions (PAN-OS, FortiGate, F5, IIS, IOS XE, ASA, FTD, pfSense, VyOS, MikroTik, nginx, Apache, HAProxy, Tomcat, vCenter, NetScaler, Check Point, Kubernetes) | Theory / docs-only | written from the vendors' import procedures; not each followed by hand |

## Windows least privilege (JEA)

| Item | Status | Evidence |
|---|---|---|
| JEA endpoints ACR.IIS (virtual account) and ACR.CertReq (as caller) on 192.0.2.190 | Live-verified 2026-11-30 08:05-08:10 CST | registered via -AsTask; NoLanguage; Get-Process / Invoke-Expression refused |
| IIS deploy through JEA after svc-acr was removed from BUILTIN\Administrators | Live-verified | target 7: import v33, read-back, HTTP.sys swap 38b5b5c5… -> 44a518d2…, served cert = DB, old v16 deleted; `acr rollback 7` -> 38b5b5c5…, redeploy -> 44a518d2…; HTTPS 200 |
| svc-acr refused on the default (full) endpoint | Live-verified | Access is denied |
| AD CS enrollment through ACR.CertReq after svc-acr-cert left Remote Management Users | Live-verified | certutil ping ok; jea-test (jea.ad.example.com) versions 32 and 34 issued from ACRDevice |
| Break-glass admin EXAMPLE\acr-breakglass | Live-verified | whoami + IsInRole(Administrators) over WinRM |

## Backups, HA, metrics

| Item | Status | Evidence |
|---|---|---|
| Encrypted backup (X25519 -> AES-256-GCM), DB and vault key in separate files | Live-verified 2026-11-30 08:14 CST | lab-acr `acr backup` wrote acr-db (176 KB) + acr-vaultkey (445 B), 0600, no plaintext markers |
| KEK separation + restore | Live-verified | KEK private key only on the box (sec/backup-kek.pem); files copied off, `acr restore` on the box: integrity ok, 22 certs / 34 versions / 12 devices / 27 targets / 207 audit rows, vault key opened 6 sealed secrets; restored copy shredded |
| Tamper / wrong KEK / no-overwrite / wrong vault key | Simulated | tests/test_backup_metrics.py |
| HA standby (ACR_HA_ROLE=standby refuses run-once; /healthz role; ha-status) | Live-verified (single node) | lab-acr: run-once refused, ha-status standby; no second node in the lab, promotion is documented (docs/HA.md), not exercised |
| Prometheus /metrics (token-protected) | Live-verified | temp server on lab-acr: 401 without token, 165 lines with token, per-cert expiry, per-binding is-latest/status, backup age, HA role |
| Alert rules deploy/prometheus/acr-alerts.yml | Simulated | every metric they use exists (test); not loaded into a Prometheus server in the lab |

## Discovery, CT, revocation

| Item | Status | Evidence |
|---|---|---|
| Network TLS discovery on lab subnets | Live-verified 2026-11-30 08:18-08:25 CST | lab-acr: 198.51.100.0/24, 203.0.113.0/24, 192.0.2.3, 192.0.2.190; ports 443,8443,4443,5986,636,18443-18445; 10 probes/s; 4080 probes in 6m51s; 19 endpoints, 12 matched to ACR certs (Panorama, PA-VM, PA-440, C8KV x2, VyOS x2, pfSense, FTD, F5 VIPs x3), 7 unmanaged incl. **198.51.100.251:443 serving the expired \*.example.com (2026-03-08)**, UniFi (50.1/60.1), ittool (50.200), WinRM listener (1.190:5986) |
| Scan scope refusal | Live-verified | 10.0.0.0/24 refused (outside ACR_SCAN_ALLOW) |
| CT monitoring example.com | Live-verified | Cert Spotter: 1 unexpired cert logged (pa440.lab.example.com, LE production), matched as ACR-issued; 0 unknown. crt.sh returned 502, then 404, then an empty 200, so Cert Spotter is now primary |
| Revocation at the CA (ACME) | Live-verified | LE staging iis-le v31 (never deployed) revoked reason superseded 08:25 CST; staging CRL showed it revoked on the next check |
| CRL checks | Live-verified | 12 LE staging deployed versions CRL good; CRL signature verified |
| AD CS revocation status | Live-verified 2026-11-30 09:03 CST | Was a finding (http CDP did not resolve from lab-acr). AD DNS already had pki.ad.example -> 192.0.2.190 and IIS site ACR-PKI serves CertEnroll on :80, but lab-acr resolves via UniFi 198.51.100.1; added a Route53 A record (private IP). After the 15 min negative cache expired: CRL HTTP 200 (1350 B, nextUpdate 2026-12-07), all 8 AD CS versions `crl:good` with the CRL signature verified; ldap:// CDP skipped as not-checkable |
| AD CS revoke via JEA Revoke-AcrCert | Simulated | needs CA officer rights for the enrollment account (not granted) |
| OCSP | Simulated (code path) | LE dropped OCSP; AD CS has no OCSP responder in the lab |

## HA awareness and device-side keys

| Item | Status | Evidence |
|---|---|---|
| PAN-OS HA state in preflight (standalone detection) | Live-verified 2026-11-30 08:40 CST | PA-440, Panorama (local) and Panorama PA-VM all reported `ha: {enabled: false}`; deploys proceed |
| PAN-OS passive-member refusal, HA config sync, Panorama push to HA peers | Simulated | tests/test_ha_awareness.py (passive/suspended refused unless allow_passive; waits for sync then `request high-availability sync-to-remote running-config`; peer serials added to push). No PAN-OS HA pair in the lab |
| BIG-IP failover/sync status in preflight | Live-verified 2026-11-30 08:42 CST | F5 17.1.2.2: failover ACTIVE, sync Standalone, no device groups (device_trust_group/gtm excluded) |
| BIG-IP STANDBY refusal + config-sync to group after save | Simulated | tests/test_ha_awareness.py. Standalone in the lab; FortiGate HA deliberately not touched |
| FortiGate HA (FGCP) primary check in preflight | Live-verified 2026-11-30 16:22 CST | 61E 7.4.9: mode a-p, 1 member, connected unit primary; deploys proceed. HA settings not changed |
| FortiGate secondary refusal + cluster checksum wait after a change | Simulated | tests/test_fortigate.py (secondary refused unless allow_secondary; waits for ha-checksums to match, times out with an error). The lab cluster has one member |
| Device-side key: PAN-OS (`key_location: device`) | Live-verified 2026-11-30 08:40-08:43 CST | PA-440 11.1.6-h40: `request certificate generate ... signed-by external` RSA-3072 acr-pa440-dk-20261130-v35, CSR signed by AD CS (request 12, ACRDevice), signed cert imported onto the device key, bound to SSL/TLS profile acr-dk-test, commit 39788 OK, mgmt check OK. DB key_enc `device:pa440` (no key stored) |
| Device-side key: BIG-IP | Live-verified 2026-11-30 08:44 CST | F5 17.1.2.2: `tmsh create sys crypto key ... gen-csr` RSA-4096 acr-f5-dk4-20261130-v36, AD CS signed, installed, client-ssl acr-test-dk-ssl cert-key-chain points at it. First try with RSA-3072 failed cleanly (TMOS only allows 1024/2048/4096) and rolled back; ACR now refuses rsa3072 for BIG-IP device keys |
| Key export denied for device-held keys | Live-verified | `acr export pa440-dk --format pkcs12` and `f5-dk4` -> ExportDenied, no file written |
| Device-side key: Cisco IOS XE, FTD, others | Theory / docs-only | not implemented: IOS XE `crypto key generate` + `crypto pki enroll` terminal enrollment is possible but not automated; keys are generated on ACR and pushed |

## Updates and releases

| Item | Status | Evidence |
|---|---|---|
| `acr update` signature and hash verification | Simulated | tests/test_update.py (wrong key, edited SHA256SUMS, tampered package, missing .sig, site key file) + Ubuntu 24.04 container 2026-11-30 11:21 CST: tampered .deb refused (rc 2) |
| `acr update` upgrade (DEB, offline `--from`) | Simulated | Ubuntu 24.04 container: 0.3.0-beta.1 -> 0.3.0-beta.2 from signed release directories: backup, apt install, `acr migrate`, restart, `/healthz` version 0.3.0-beta.2 |
| `acr update` automatic rollback | Simulated | same container: 0.3.0-beta.3 with a deliberately broken migration -> migrate failed -> beta.2 reinstalled, DB + vault key restored (acr:acr 0600), `/healthz` 0.3.0-beta.2. Unit tests cover the health-check failure and missing rollback package |
| `acr update` online (GitHub releases API) | Live-verified | 2026-11-30 11:49 CST, against the published pre-release `acr-v0.3.0-beta.1` (network-tools GitHub releases): Ubuntu 24.04 container, local build 0.3.0-beta.0 → `--check-only` exit 10 → `acr update` downloaded, signature OK with `acr-release-2026-1`, backup, apt install, migrate, restart, `/healthz` 0.3.0-beta.1 → `--check-only` exit 0 (up to date). Container, so restart used `ACR_UPDATE_RESTART_CMD` (no systemd) |
| `acr update` RPM kind | Live-verified | 2026-11-30 11:50 CST, Rocky Linux 9 container, same online release: 0.3.0-beta.0 → 0.3.0-beta.1 via `dnf install`, migrate, `/healthz` 0.3.0-beta.1, `rpm -K` digests + signatures OK with the published release GPG key |
| `acr update` MSI / source kinds | Simulated (code path) | MSI and source kinds not run on a real host |
| Release build (`packaging/release.sh`) | Live-verified | 0.3.0-beta.1 built 2026-11-30 from the public network-tools tree with the production keys: DEB, RPM, MSI (msitools/osslsigncode, Authenticode verify OK), source tarball, release.json, SHA256SUMS + Ed25519 .sig + GPG .asc; artifact contents scanned (0 hits, gitleaks clean). Image step not run |
| GUI Check for updates button | Unit-tested; live check in RS-101 | only on click (no background check), admin + CSRF, offline message, signed download, hash-mismatch refusal, Authenticode on MSI |
| GUI Install button + root install helper (checkout layout) | Live-verified | 2026-12-06 16:06-16:21 CST, lab Ubuntu 24.04 VM (systemd), throwaway instance in a separate user and dirs, test releases signed with a throwaway key through a root-owned `ACR_UPDATE_PUBKEYS_FILE`: page without the helper shows the `sudo` command and how to enable; `--enable-gui-install` (helper code from the signed release); no acknowledgement → 400; Install now t.1 → t.2 in 7 s (backup, unpack as the service user, pip, migrate, restart, `/healthz`, version drop-in rewritten); scheduled 22:10 UTC install started 22:10:01; second request while pending → 409; scheduled + Cancel → helper logged `cancelled`, nothing installed; forced failure (broken t.5 build) → health check failed → t.3 reinstalled, DB + vault key restored (owner kept), healthy; refused: extra request key, path as version, downgrade, tampered package, symlinked package, symlinked request; audit chain verifies with every step |
| GUI install helper, DEB / RPM / system source layout | Unit-tested | same helper code; installs through the `acr update` paths live-tested above (apt/dnf/install.sh) |
| CI release workflow | Theory / docs-only | `packaging/ci/release.yml.example`, not run |


## Encryption levels (2026-12-06)

Lab tiered CA: OpenSSL 3.5.9 on Windows Server 2025, one root + issuing CA per level. One TLS leaf and one IKE leaf per
level, imported with the PAN-OS XML API, bound to the management SSL/TLS profile (TLS 1.3 only, AES-256-GCM, SHA-384,
ECDHE), then probed with OpenSSL 3.5 (handshake, chain verify, TLS 1.2 refusal, cipher suites, signature algorithms).

| Level | PAN-OS 12.1.9 FIPS-CC PA-VM | PAN-OS 11.1.6-h40 PA-440 (non-FIPS) |
|---|---|---|
| rsa2048, rsa3072, rsa4096, rsa4096-sha512 | PASS: import, mgmt TLS 1.3 `TLS_AES_256_GCM_SHA384`, verify OK; `rsa_pss_rsae_sha256/384/512` accepted | PASS (same) |
| ec256 | PASS (`ecdsa_secp256r1_sha256`) | PASS |
| ec384 | PASS (`ecdsa_secp384r1_sha384`); **left as the management certificate** | PASS; management restored to its previous profile afterwards |
| ec521 | PASS for import and TLS (`ecdsa_secp521r1_sha512`); on-box key/CSR generation refuses P-521 | same |
| mldsa44/65/87 | FAIL: CA certificates import, every leaf fails "Certificate chain cannot be validated, required CAs not found" | FAIL: "Unknown certificate algorithm" (root, issuing and leaf) |

Both firewalls refused TLS 1.2, AES-128-GCM and ChaCha20 with this profile. On-box CSR generation: RSA 2048/3072/4096 and
EC P-256/P-384 PASS on both. PAN-OS 11.2 (Panorama-managed PA-VM) refused ML-DSA in an earlier run; classical levels were
not retested there. Reference: an OpenSSL 3.5 server negotiated every level, ML-DSA included, with TLS 1.3 and
`SecP384r1MLKEM1024` / `MLKEM1024`.

`acr levels` encodes these results; `deploy` refuses ML-DSA on PAN-OS before any change.

### ACR `level-test` live run (2026-12-06, about 1:00–1:25 AM CST)

`acr level-test --live` issued each level from the `opensslca` issuer and pushed it to both firewalls on a
non-management SSL/TLS profile (`T100-ACR-PROF`, created for the test). Management certificates were not changed
(12.1.9 FIPS-CC stayed on `T100-MGMT` / `T100-EC384-TLS`; the PA-440 stayed on `acr-mgmt`).

| Level | Issued | 12.1.9 FIPS-CC PA-VM | PA-440 11.1.6-h40 |
|---|---|---|---|
| rsa2048 | yes | PASS | PASS |
| rsa3072-sha384 | yes | PASS | PASS |
| rsa4096-sha512 | yes | PASS | PASS |
| ec256 | yes | PASS | PASS |
| ec521 | yes | PASS | PASS |
| mldsa65 | yes | FAIL, refused before any change (FIPS-CC cannot validate an ML-DSA signature) | FAIL, refused before any change ("Unknown certificate algorithm") |
| mldsa87 | yes | FAIL, same gate as mldsa65 | FAIL, same gate as mldsa65 |
| ec384 | yes | PASS (left bound on `T100-ACR-PROF`) | PASS (left bound on `T100-ACR-PROF`) |

Two earlier issuance bugs (PowerShell treating openssl stderr as a fatal error; WinRM command line too long for an
ML-DSA-87 CSR) were fixed in 0.3.0-beta.9 and confirmed on this run. IKE peer certificates for the strongSwan 6 test
(`ike-peer.lab.test`, P-384 and ML-DSA-87) were also signed through the same issuer and verified.

### ACR `level-test` live run on F5, Cisco, pfSense, VyOS and MikroTik (2026-12-06, about 3:10–3:55 AM CST)

ACR 1.0.0-rc.1 `acr level-test --live`, issuer: the same tiered OpenSSL CA (one root + issuing CA per level). F5 used a
new client-ssl profile `acr-lvtest-clientssl` (no virtual server); the other devices were install-only (certificate
store / trustpoint, no service binding), so no management certificate changed. ec256 ran last and stays installed.

| Level | F5 BIG-IP 17.5.1 | Cisco C8000V IOS XE 17.18.05 | Cisco FTDv 7.4.2 (FDM) | pfSense 2.9.2 | VyOS 2026.11 rolling | MikroTik CHR 7.24 |
|---|---|---|---|---|---|---|
| rsa2048 | PASS | PASS | PASS (re-run; first try clashed with a soak deploy: "Failed to start deployment job") | PASS | PASS | PASS |
| rsa3072 | PASS | PASS | PASS (re-run, same clash) | PASS | PASS | PASS |
| rsa3072-sha384 | PASS | PASS | PASS | PASS | PASS | PASS |
| rsa4096 | PASS | PASS | PASS | PASS | PASS | PASS |
| rsa4096-sha512 | PASS | PASS | PASS | PASS | PASS | PASS |
| ec256 | PASS | FAIL: device refuses the ECDSA PKCS#12 import | PASS | PASS | PASS | PASS |
| ec384 | PASS | FAIL: same | PASS | PASS | PASS | PASS |
| ec521 | FAIL: "SSL profile has an unsupported named curve", rolled back | FAIL: same as ec256 | PASS | PASS | PASS | PASS |
| mldsa44 / 65 / 87 | FAIL: refused before any change (BIG-IP cannot use ML-DSA, earlier lab run) | FAIL: ACR refused before sending (PKCS#12 cannot carry an ML-DSA key) | FAIL: ACR refused before sending (import format cannot carry ML-DSA) | FAIL: same as FTD | FAIL: **device refused** "Invalid private key on certificate", commit failed (nothing changed) | FAIL: same as FTD |

Every level was issued (11 of 11, ML-DSA included). `levels.py` was updated from this run: IOS XE is RSA only, BIG-IP
refuses P-521, FTD / pfSense / VyOS / MikroTik take P-521, and ML-DSA is refused up front on all six kinds. For ML-DSA on
FTD, pfSense and MikroTik the device was never asked: ACR has no import format that carries an ML-DSA key for them.


## Let's Encrypt max-encryption run (2026-12-07)

**Status: PASSED** (one deploy skipped: fw156 was unreachable). 2026-12-07 about 9:32–9:45 AM America/Chicago, ACR 1.0.0 (`96e4ed7`) on lab-gui (`198.51.100.236:8443`, scheduler off). Throwaway names and objects only; no management certificates were changed. Staging first, then production. DNS-01 through the existing accounts: Route 53 (`aws-route53-lab`, zone `example.com`) and Cloudflare (`example.net`). Public A records pointed at private lab IPs and resolved from the operator PC.

Both directories advertised `classic`, `shortlived` and `tlsserver`. Observed lifetimes: staging default (no profile, so `classic`) **64 days**; production `classic` **90 days**; `shortlived` **160 hours** on staging and production. `shortlived` certificates have an empty Subject CN and the name in SAN only.

### Issued

| Certificate | Provider | Directory | Key | Profile | Lifetime | Result |
|---|---|---|---|---|---|---|
| lemax-pr-ec384 | Route 53 | production | ECDSA P-384 / SHA-384 | classic | 90 days | Issued (YE1) |
| lemax-pr-short | Route 53 | production | ECDSA P-384 / SHA-384 | shortlived | 160 hours | Issued (YE2, no CN) |
| lemax-prcf-ec384 | Cloudflare | production | ECDSA P-384 / SHA-384 | classic | 90 days | Issued (YE2) |
| lemax-prcf-short | Cloudflare | production | ECDSA P-384 / SHA-384 | shortlived | 160 hours | Issued (YE2, no CN) |
| lemax-st-ec256 | Route 53 | staging | ECDSA P-256 / SHA-256 | classic | 64 days | Issued |
| lemax-st-ec384 | Route 53 | staging | ECDSA P-384 / SHA-384 | classic | 64 days | Issued |
| lemax-st-ec521 | Route 53 | staging | ECDSA P-521 | classic | — | **Refused** by Let's Encrypt: `badCSR`, "ECDSA curve P-521 not allowed" |
| lemax-st-iis | Route 53 | staging | ECDSA P-384 / SHA-384 | classic | 64 days | Issued |
| lemax-st-rsa2048 | Route 53 | staging | RSA-2048 / SHA-256 | classic | 64 days | Issued (key exception flagged) |
| lemax-st-rsa3072 | Route 53 | staging | RSA-3072 / SHA-256 | classic | 64 days | Issued |
| lemax-st-rsa4096 | Route 53 | staging | RSA-4096 / SHA-384 | classic | 64 days | Issued |
| lemax-st-short | Route 53 | staging | ECDSA P-384 / SHA-384 | shortlived | 160 hours | Issued (no CN) |
| lemax-stcf-ec384 | Cloudflare | staging | ECDSA P-384 / SHA-384 | classic | 64 days | Issued |
| lemax-stcf-rsa4096 | Cloudflare | staging | RSA-4096 / SHA-384 | classic | 64 days | Issued |
| lemax-stcf-short | Cloudflare | staging | ECDSA P-384 / SHA-384 | shortlived | 160 hours | Issued (no CN) |

A new staging issuer `le-staging-cf` (Cloudflare DNS account) was added for the Cloudflare staging path. Temporary `_acme-challenge` TXT records were removed after each order.

### Deployed and verified

Throwaway profiles and install-only slots (`acr-lemax-profile`, `acr-lemax-clientssl`). Not used: management, admin-gui, httpd, https-server, mgmt-web, webgui, or existing soak / `acr-cf-test` objects.

| Device | Version | Object | Certificate | How verified |
|---|---|---|---|---|
| Cisco C8000V 17.18 (198.51.100.34) | IOS XE | trustpoint only (not `https-server`) | staging RSA-4096 (Route 53 and Cloudflare) | ACR read-back |
| Cisco FTDv 7.4.2 (198.51.100.184) | FDM | internal certificate only (not `mgmt-web`) | staging RSA-4096 | ACR read-back |
| F5 BIG-IP (198.51.100.251) | 17.x | new client-ssl `acr-lemax-clientssl` (no VIP) | staging ECDSA P-384 | ACR read-back |
| FortiGate 61E (192.0.2.2) | FortiOS 7.4.9 FIPS-CC | new ssl-ssh-profile `acr-lemax-profile` (not admin-gui) | production ECDSA P-384 | ACR read-back |
| HAProxy 2.8 on lab-acr :9447 | 2.8.30 | combined PEM test listener | staging Cloudflare ECDSA P-384 | TLS from the operator PC: P-384, SHA-384, TLS 1.3 AES-256-GCM-SHA384, SAN matched |
| IIS 10 (192.0.2.190) | Windows Server 2025 | SNI bindings on test site `ACR-Test` | staging ECDSA P-384 and production Cloudflare ECDSA P-384 | TLS from the operator PC, both SNI names, 4-certificate chain, TLS 1.3 AES-256-GCM-SHA384 |
| MikroTik CHR (198.51.100.124) | RouterOS 7.24 | certificate store only (www-ssl not changed) | staging ECDSA P-384 | ACR read-back |
| nginx :9443 and Apache :9444 on lab-acr | Ubuntu 24.04 | existing test vhosts | staging ECDSA P-384 (nginx); staging `shortlived` P-384 (Apache) | TLS from the operator PC: P-384, SHA-384, lifetimes 64 days / 160 hours, empty CN on the short-lived cert |
| PA-440 (192.0.2.3) | PAN-OS 11.1.6-h40 | new SSL/TLS profile `acr-lemax-profile` | staging ECDSA P-384 | ACR read-back |
| PA-VM (203.0.113.254) | PAN-OS 12.1.9 FIPS-CC | new SSL/TLS profile `acr-lemax-profile` | production ECDSA P-384 | ACR read-back |
| pfSense (198.51.100.126) | 2.9.2 | certificate manager only (web GUI not changed) | staging RSA-4096 | ACR read-back |
| VyOS (198.51.100.97) | 2026.11 rolling | PKI only (HTTPS API not changed) | staging ECDSA P-384 | ACR read-back |

fw156 (198.51.100.156, PAN-OS FIPS-CC) was not updated: deploy failed immediately with `ConnectError: [Errno 113] No route to host` and rolled back with nothing installed. That is a reachability miss, not a Let's Encrypt or adapter limit.

OpenSSL on the operator PC reported `Verify return code: 20 (unable to get local issuer certificate)` for every handshake, including production. The served chain had four certificates; this is the PC's OpenSSL trust store (staging roots are not in it; the production YE2 path may also be missing there). The leaf, SAN, key type and dates matched ACR.

### Vendor and CA limits from this run

- Let's Encrypt will not issue ECDSA P-521 (`badCSR`). Highest issued: ECDSA P-384 / SHA-384, or RSA-4096 / SHA-384.
- Let's Encrypt still does not issue ML-DSA (not attempted here; already refused in the 2026-12-06 level-test against this CA path).
- `shortlived` is available in staging and production. Certificates last 160 hours, omit the Subject CN, and keep the name in SAN.
- Staging `classic` certificates in this run lasted 64 days, not 90. Production `classic` lasted 90 days.
- Cisco C8000V: only RSA was installed (this IOS XE build still rejects ECDSA PKCS#12). RSA-4096 imported on a trustpoint.
- FIPS-CC PAN-OS 12.1.9 and FortiGate 7.4.9 accepted production ECDSA P-384 with the existing ISRG Root X1 `extra_ca_pem`.

## Unattended renewal soak

**Status: PASSED.** 2026-12-06 03:08 to 2026-12-07 03:08 America/Chicago. ACR 1.0.0-rc.1 as systemd `acr-soak`
(separate from the everyday lab instance), scheduler interval 120 s. A lab CA issued 45-minute certificates
(`localca` `minutes: 40` plus the 5-minute back-dated start), so each certificate renewed at two-thirds of its
lifetime, about every 25-27 minutes.

- **Interruptions (planned, all recovered):** code swap to the published 1.0.0-rc.1 (`c9ff9bc`) plus a restart at
  2026-12-06 03:41; `systemctl restart` at +8 h (2026-12-06 11:08); `kill -9` of the service at +16 h
  (2026-12-06 19:08). systemd brought it back (`Restart=always`; one recorded restart).
- **Checks:** every 10 minutes a monitor wrote a per-target table (successful deploy+verify runs, failures, the
  last error, whether the deployed certificate was still valid) and, for nginx, Apache and IIS, compared the
  certificate the live listener served with the one ACR deployed. Every run went to an append-only events log.
- **Pass rule (met):** each target that was in the soak from the first hour completed 50 or more deploy+verify
  cycles, no check found an expired deployed certificate, and the final state was `ok`.
- **Totals:** 621 issue checks ok, 0 failed, 0 expired-cert checks. 56 or 57 deploy+verify cycles per target (table below).
- **Non-management slots only:** nothing touched management certificates.
- **After the soak:** the scheduled end job stopped and disabled `acr-soak` at 2026-12-07 03:08 America/Chicago
  and removed the monitor cron; logs and `~/acr-soak/SOAK-SUMMARY.md` were kept. Soak certificates and profiles
  were left on the devices.

Not soak-tested (tested earlier, see the rows above): Panorama template push, Cisco ACI (APIC simulator, not in the soak), and
every management-certificate binding.

### Results (final check 2026-12-07 03:08 America/Chicago)

| Target | Device / version | Slot used | Deploy+verify | Live TLS | Verdict |
|---|---|---|---|---|---|
| pa440/soak-pa440 | PA-440, PAN-OS 11.1.6-h40 | SSL/TLS profile `acr-soak-profile` (partial commit) | 56 | — | PASS |
| pavm121/soak-pa121 | PA-VM, PAN-OS 12.1.9, FIPS-CC | SSL/TLS profile `acr-soak-profile` | 56 | — | PASS |
| fgt-primary/soak-fgt | FortiGate 61E, FortiOS 7.4.9, FIPS-CC | SSL inspection profile `acr-soak-profile` | 56 | — | PASS |
| iis/soak-iis | IIS 10, Windows Server 2025 | SNI binding on a test site (JEA endpoint) | 56 | match | PASS |
| web-nginx/soak-web | Ubuntu 24.04 nginx | PEM files, test vhost on 9443 | 56 | match | PASS |
| web-apache/soak-web | Ubuntu 24.04 Apache | PEM files, test vhost on 9444 | 56 | match | PASS |
| f5/soak-f5 | F5 BIG-IP 17.5.1 | client-ssl profile `acr-soak-clientssl` (no VIP) | 56 | — | PASS |
| c8kv/soak-c8kv-rsa | Cisco C8000V, IOS XE 17.18 | trustpoint only (RSA-3072; ECDSA PKCS#12 is refused by this build) | 56 | — | PASS |
| ftd/soak-ftd | Cisco FTDv 7.4.2 (FDM) | internal certificate only | 57 | — | PASS |
| pfsense/soak-pfsense | pfSense 2.9.2 | certificate manager only (the web GUI is management) | 57 | — | PASS |
| vyos/soak-vyos | VyOS 2026.11 rolling | PKI only (the HTTPS API is management) | 57 | — | PASS |
| chr/soak-chr | MikroTik CHR, RouterOS 7.24 | certificate store only | 57 | — | PASS |


## Integrations branch (acr-integrations), 2026-12-06

See the full table in [integrations/README.md](integrations/README.md#what-was-tested-and-how). Summary: SMTP reports live against a local throwaway sink; monitoring API live with curl on a throwaway instance;
central revocation live against DigiCert/Sectigo OCSP, Let's Encrypt production (a really revoked cert) and staging CRLs, Google Trust Services CRL, and the lab AD CS base + delta CRL (fetched via a lab Windows workstation);
SolarWinds, ScienceLogic, ServiceNow and Prometheus/Grafana guides are simulated from public vendor documentation.
