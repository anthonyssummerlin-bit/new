# Certificate placement: new vs rotate

Getting a certificate and its chain onto a device is half the job. The other half is putting it in the right
place: the service, profile or trust list that actually uses it. That place is either brand new (nothing
there yet) or already in use with a certificate that is about to expire (rotation in place).

ACR treats both as one binding with three moves:

- **New placement**: `create: true` makes the object (always an `acr-*` or explicitly named lab object; ACR
  never creates GlobalProtect portals/gateways, virtual servers or policies). Rollback deletes what ACR created.
- **Rotate in place**: the binding names an existing object; only the certificate/CA reference inside it
  changes, everything else is kept. Rollback restores the exact previous reference.
- **Single slot** (admin GUI, management web, SSL VPN server cert, ...): there is only one place, so new and
  rotate are the same change; rollback restores the previous certificate.

Status: **Live** = exercised against real hardware/VMs in the lab (dates in [TESTING-STATUS.md](TESTING-STATUS.md));
**Unit** = covered by mock tests only; **Inferred** = built from vendor docs, no device available.

## Matrix

| Vendor | Binding | What it places | New placement | Rotate in place | Rollback |
|---|---|---|---|---|---|
| PAN-OS | `ssl-tls-profile` | leaf in an SSL/TLS service profile | Live (PA-440, Panorama, FIPS PA-VM) | Live (all three) | Live |
| PAN-OS | `management` | mgmt GUI via its SSL/TLS profile | Live (Panorama default cert → ACR profile) | Live (PA-440, PA-VM via template) | Live (exact previous profile / default cert) |
| PAN-OS | `gp-portal` | GlobalProtect portal server cert (portal → SSL/TLS profile) | Live 2026-12-01 (FIPS PA-VM .156, PA-440): new ACR profile, portal re-pointed | Live (renew-now inside the ACR profile) | Live (portal back to its previous profile; profile cert restored) |
| PAN-OS | `gp-gateway` | GlobalProtect gateway server cert | Unit | Live 2026-12-01 (FIPS PA-VM .156, PA-440): cert swapped inside the gateway's existing profile, renew-now | Live (previous cert back in the profile) |
| PAN-OS | `certificate-profile` | CA chain in a client-cert-auth certificate profile (GP, captive portal, ...) | Live 2026-12-01 (FIPS PA-VM .156, PA-440) | Live 2026-12-01 (`match_ca` names the expiring CA; earlier `acr-ca-*` replaced; other CAs + OCSP kept) | Live (exact previous CA list / ACR profile deleted) |
| PAN-OS | `cert-references` | every SSL/TLS profile on the old cert | n/a (moves existing refs) | Live (3 profiles, direct + template) | Live |
| PAN-OS via Panorama | all of the above | template objects, pushed to the firewall (template stack) | Live (ssl-tls-profile, management; 2026-12-01: certificate-profile, gp-portal) | Live (2026-12-01: certificate-profile CA rotate, gp-portal renew, gp-gateway rotate) | Live |
| FortiGate | `admin-gui` | `system global admin-server-cert` | single slot, Live (FIPS 61E) | single slot, Live | Live |
| FortiGate | `sslvpn` | `vpn ssl settings servercert` | single slot, Live 2026-12-01 (FIPS 61E, lab SSL VPN, listener disabled) | single slot, Live (renew-now) | Live |
| FortiGate | `ssl-ssh-profile` | server cert of a replace-mode (inbound inspection) profile | Live (clone of deep-inspection → acr-test-profile) | Live (renew-now, AD CS + LE) | Live |
| FortiGate | `user-peer` | CA of a PKI user (`config user peer`) for certificate auth | Live 2026-12-01 (FIPS 61E) | Live 2026-12-01 | Live (previous CA / ACR peer deleted) |
| F5 BIG-IP | `client-ssl` | certKeyChain of a client-ssl profile | Live (acr-test-clientssl) | Live (v2 → v3) | Live |
| F5 BIG-IP | `server-ssl` | cert/key/chain of a server-ssl profile (BIG-IP → pool mTLS) | Live 2026-12-01 (acr-lab-serverssl, LE staging) | Live (lab-pool-mtls, lab CA; also renew-now) | Live (ACR-created profile deleted; `default.crt` + `default.key` + chain none restored) |
| F5 BIG-IP | `cert-references` | every client-ssl profile on the old cert (SNI-aware) | n/a | Live (3 VIPs) | Live |
| F5 BIG-IP | `httpd` (alias `management`) | Configuration utility / iControl REST certificate (`sys httpd ssl-certfile` / `ssl-certkeyfile`) | single slot, Live 2026-12-01 (lab CA, F5.example.com) | Live (renew-now) | Live (previous wildcard `server.crt` restored, 443 + REST returned) |
| Cisco IOS XE | `https-server` | `ip http secure-trustpoint` | single slot, new trustpoint each version, Live | Live | Unit |
| Cisco FTD (FDM) | `mgmt-web` | mgmt web UI cert + trust chain | single slot, Live | Live | Unit |
| pfSense | `webgui` | webGUI cert | single slot, Live | Live | Live (old cert kept) |
| VyOS | `https` | `service https certificates` | single slot, Live | Live | Unit |
| MikroTik | `www-ssl`, `api-ssl` | service certificate | single slot, Live (www-ssl) | Live | Unit |
| IIS | `iis-site` | HTTP.sys SNI/IP binding (`netsh http add/update sslcert`) | Live (add when the endpoint has no cert) | Live (3 renewals) | Live |
| nginx / Apache / files | `files` | PEM files + reload | Live (new files) | Live (backup + overwrite) | Live |
| Cisco ACI (APIC) | `https-keyring` (alias `management`), `ca-trust` / `pki-tp`, `cert-auth-ca`, `user-cert` / `aaa-user-cert` | APIC management HTTPS (`pkiTP` + `pkiKeyRing` + `commRsKeyRing`); fabric CA store; client-cert CA; self-signed user cert | single slot, Live 2026-12-01 (APIC simulator 6.2(3g); lab CA, AD CS, Let's Encrypt staging RSA-4096) | Live (lab CA, AD CS, LE staging RSA-4096; new versioned key ring) | Live (previous key ring restored; 443 + API returned). Failure-safety (expired / wrong or incomplete chain / foreign key ring / RSA-3072) refused or rolled back with the old leaf still serving. |
| Kubernetes TLS Secret | `secret` | `kubernetes.io/tls` Secret (tls.crt chain, tls.key, ca.crt) | Live 2026-12-12 (k3s v1.37.3; first create, rollback deletes it) | Live (update keeps labels/annotations/ownerReferences; RSA-3072 and ECDSA P-384) | Live |
| Inferred adapters (ASA, SRX, AOS-CX, NetScaler, Check Point, SCM, FortiManager, vCenter, ESXi, ONTAP, iDRAC, iLO) | see [ADAPTERS.md](ADAPTERS.md) | | Inferred | Inferred | Inferred |

## Choosing the CA for trust-list placements

`certificate-profile` (PAN-OS) and `user-peer` (FortiGate) place a **CA**, not a leaf. ACR uses the chain of the
certificate it issued for the target: PAN-OS adds the whole chain (root first, plus `extra_ca_pem`), FortiGate
points the peer at the issuing CA (`ca_level: "root"` for the top of the chain). The chain is imported (or found
already on the device) before the placement changes, so a rotation never leaves the profile pointing at a CA
that is not there.

## GlobalProtect live run (2026-12-01)

Lab-only objects were created first, standing in for existing customer config: two lab loopbacks (benchmark-range addresses)
in an isolated virtual router `acr-lab-vr` and zone `acr-lab-gp` (no routes; the default VR and in-band mgmt were not
touched), SSL/TLS profiles `lab-gp-portal-prof` / `lab-gp-gw-prof` on the existing wildcard certificate, certificate
profile `lab-gp-certprof` holding an "expiring" CA (a lab intermediate on the PA-VM, a public intermediate on the PA-440), portal
`acr-lab-portal` and gateway `acr-lab-gw` (PAN-OS 11.1 needs `custom-login-page`, `tunnel-mode` and an interface in a
virtual router before a portal/gateway commits). Every step below is a full ACR deploy with a commit and read-back.

| Binding | Test | FIPS-CC PA-VM 11.1.6-h7 (.156) | PA-440 11.1.6-h40 (normal mode) |
|---|---|---|---|
| `certificate-profile` new (`acr-gp-certprof`, create) | deploy → rollback (profile deleted) → deploy | OK, commits 35-37 | OK, commits 40846-40856 |
| `certificate-profile` rotate (`lab-gp-certprof`, `match_ca` = expiring CA) | deploy (expiring CA replaced by the AD CS chain) → rollback (exact old CA list) → deploy | OK, commits 38-40 | OK, commits 40861-40871 |
| `gp-portal` new SSL/TLS profile (`acr-gp-portal-prof`, LE staging) | deploy (portal re-pointed) → rollback (back to `lab-gp-portal-prof`) → deploy → renew-now → rollback | OK, commits 27-31 | OK, commits 40803-40818 |
| `gp-gateway` rotate inside `lab-gp-gw-prof` (AD CS) | deploy (wildcard → ACR cert) → renew-now → rollback | OK, commits 32-34 | OK, commits 40829-40839 |
| management profile | checked after the run | unchanged (`Management Cert`) | unchanged (`acr-mgmt`, from the earlier management test) |

Two bugs were found and fixed during the run: a deploy where the keypair was already on the device skipped
install(), so the certificate profile had no CA names (fixed: the chain is looked up from the certificate itself);
and on the PA-VM the profile also picked up the device's `extra_ca_pem` root (ISRG Root X1, set for ACME), which would
have trusted every Let's Encrypt client certificate (fixed: trust-list placements use only the signature-checked
issuance path of the certificate; re-verified with renew-now on both .156 targets).

Panorama 11.1.13-h17 → managed PA-VM 11.1.6 (template TPL-LAB-DEVICE in stack TS-LAB-EDGE), 2026-12-01 01:44-02:10 CST.
The same lab objects were added to the template (the template had no vsys node yet, so `vsys1` is created first)
and pushed; every ACR step below is a Panorama commit plus a template-stack push and a read-back:

| Binding | Test | Result |
|---|---|---|
| `certificate-profile` new (`acr-gp-certprof`) | deploy → rollback (deleted) | OK, commit/push 372-375 |
| `certificate-profile` rotate in `lab-gp-certprof` (an older ACR-imported CA named in `match_ca`) | deploy → rollback → deploy | OK, 380-385 |
| `gp-portal` new ACR profile (LE staging) | deploy → renew-now → rollback | OK, 386-391 (rollback restored the pre-renew certificate) |
| `gp-gateway` rotate inside `lab-gp-gw-prof` | deploy → rollback | OK, 392-395 |

## FortiGate user-peer and F5 server-ssl live run (2026-12-01)

FortiGate 61E, FortiOS 7.4.9, FIPS-CC mode, API user with the least-privilege profile plus User & Device read-write
(without it FortiOS answers HTTP 403 on `user/peer`). Certificate: AD CS (ACRDevice template via TameMyCerts).

| Binding | Test | Result |
|---|---|---|
| `user-peer` new (`acr-lab-peer`, create) | deploy → rollback (peer deleted) → deploy | OK; peer trusts the AD CS issuing CA (read-back of `ca`) |
| `user-peer` rotate (`lab-pki-peer`, pre-created trusting the factory `Fortinet_CA`) | deploy (CA replaced) → rollback (back to `Fortinet_CA`) → deploy | OK; subject/other peer settings untouched |

F5 `server-ssl` was not run in this pass: the lab BIG-IP VM was powered off (no route to host). It was tested
later the same morning once the VM was on (section below). The admin GUI certificate and other FortiGate settings
were not changed.

FortiGate `sslvpn` (2026-12-01 01:44 CST, lab-only SSL VPN with the listener disabled, owner-approved): deploy (previous
server certificate → AD CS v52), rollback (previous certificate back), deploy, renew-now (v63), rollback (v52). API
read-back each time; no TLS handshake because the listener is off. Admin GUI certificate unchanged.

## F5 server-ssl live run (2026-12-01 08:50-09:01 CST)

BIG-IP 17.1.2.2, standalone ACTIVE, iControl REST. ACR database backup taken first. Preflight: hostname, version,
failover ACTIVE, sync Standalone, no device groups. Existing client-ssl test profiles were left unchanged.

| Binding | Test | Result |
|---|---|---|
| `server-ssl` new (`acr-lab-serverssl`, create, Let's Encrypt staging) | deploy → rollback (profile deleted) → deploy → renew-now → rollback (pre-renew certificate restored; profile kept) | OK; read-back of cert/key/chain each step; management HTTPS still answered |
| `server-ssl` rotate (`lab-pool-mtls`, pre-created from /Common/serverssl on `default.crt` / `default.key`, lab CA) | deploy → rollback → deploy → renew-now → rollback | First rollback failed (see below), then passed after the fix; read-back confirmed `default.crt` + `default.key` + chain none; management HTTPS still answered |

The first rotate rollback failed live: ACR stored only the previous certificate name (`default.crt`) and reused that
name for the key, so BIG-IP answered HTTP 400 `File object by name (/Common/default.crt) is missing` (`default.key` is
the built-in key). Rollback of an ACR-to-ACR renewal (same object name for cert and key) had already worked. The
adapter now snapshots cert, key and chain at bind time and restores that trio; a legacy stored name ending in `.crt`
still looks up a matching `.key`. Unit tests in tests/test_placement.py cover the built-in pair, the snapshot, and the
legacy name. After the fix was deployed, the rotate path was re-run in full and passed, including rollback to
`default.crt` / `default.key`.

## F5 httpd (management GUI) live run (2026-12-01 1:13–1:14 PM CST)

BIG-IP 17.1.2.2, standalone ACTIVE, iControl REST. ACR database backups were taken before the first attempt
(`backup-20261201-124228-pre-httpd.db` and later pre-retry backups). The Configuration utility was still
serving an expired `*.example.com` wildcard (serial `401d09df9c645f94606849f9c0acbec0`, notAfter
2026-03-08 5:59:59 PM CST). Binding `{"type":"httpd","verify_port":443,"verify_wait":120}` on target 58.

AD CS (template used by `adcs-lab`) denied a CSR for `F5.example.com` (`CERT_E_INVALID_NAME` — the name is
not in the permitted list). The issued certificate is from the lab CA, CN/SAN `F5.example.com`, RSA-3072.

| Step | Result |
|---|---|
| deploy (wildcard → ACR v70) | PASS; TLS serial `4dc4f48d42cdb9d2c5b7f3c5edf9ad1c263863aa`, SHA-256 `92169c3885964dc2…`, CN=`F5.example.com`; REST preflight and SSH :22 still answered |
| rollback (v70 → previous `server.crt` wildcard) | PASS; TLS serial `401d09df9c645f94606849f9c0acbec0` restored; 443 and REST returned |
| deploy again (wildcard → v70) | PASS; same v70 serial/SHA as the first deploy |
| renew-now | PASS; lab CA v71 issued and deployed; TLS serial `1023b0ea73076c1225926e43cecbe51ed870da33`, SHA-256 `2a5543620f905a55…`, notAfter 2026-12-31 1:14:13 PM CST |
| left in place | v71 (`acr-f5-httpd-labca-20261201-v71`); management HTTPS and iControl REST answer; SSH unchanged |

An earlier attempt used iControl PATCH and `bigstart stop`/`restart` in a way that could leave leftover httpd
processes holding :443/:80 (or a stale pidfile) so a new httpd could not bind, and could exhaust iControl
login tokens. The adapter now applies the change with `tmsh modify sys httpd`, waits for the **new** leaf
(not merely "443 is up"), logs out tokens on session reset, and recovers a down httpd over SSH (`bigstart start`,
reaping only Configuration-utility `httpd -DTrafficShield` PIDs if needed). SSH itself is never reconfigured.

### Management / admin GUI placements across adapters

| Vendor | Binding | Management GUI? | Tested |
|---|---|---|---|
| PAN-OS / Panorama | `management` | Yes (SSL/TLS profile on the management interface) | Live earlier (Panorama, PA-440, PA-VM via template). Not re-rotated in this pass. |
| FortiGate | `admin-gui` | Yes (`system global admin-server-cert`) | Live earlier (FIPS 61E). Not re-rotated in this pass (in-band management on 192.0.2.0/24 stays untouched). |
| F5 BIG-IP | `httpd` / `management` | Yes (Configuration utility / iControl REST) | Live this pass (deploy / rollback / redeploy / renew; v71 left in place). |
| Cisco IOS XE | `https-server` | Yes (`ip http secure-trustpoint`) | Live earlier; rollback unit-tested only. Not re-rotated in this pass. |
| Cisco FTD (FDM) | `mgmt-web` | Yes | Live earlier; rollback unit-tested only. Not re-rotated in this pass. |
| pfSense | `webgui` | Yes | Live earlier including rollback. Not re-rotated in this pass. |
| VyOS | `https` | Yes | Live earlier; rollback unit-tested only. Not re-rotated in this pass. |
| MikroTik | `www-ssl` | Yes | Live earlier; rollback unit-tested only. `api-ssl` not separately live-tested. |
| IIS | `iis-site` | No — HTTP.sys site bindings, not the Windows admin / WinRM / RDP certificate | Live for site bindings only. |
| nginx / Apache / files | `files` | Only if you point the files at the host's admin vhost | Live for file placement, not a vendor GUI. |
| FortiManager | `admin-gui` | Yes (inferred) | Inferred, not live-tested (no run in this pass). |
| Cisco ACI (APIC) | `https-keyring` / `management`, also `ca-trust`, `cert-auth-ca`, `user-cert` | Yes (comm policy key ring) | Live on an APIC simulator 6.2(3g): lab CA, AD CS and Let's Encrypt staging RSA-4096 for management HTTPS; CA trust, client-cert CA, and self-signed user-cert placements. AD CS v76 left in place. Hardware fabrics with leaf switches were not tested. |
| Junos SRX | `web-management` | Yes (inferred) | Inferred, not live-tested. |
| VMware vCenter | machine SSL | Yes (inferred) | Inferred, not live-tested. |
| ESXi | hostd / rhttpproxy cert | Yes (inferred) | Inferred, not live-tested. |
| Dell iDRAC / HPE iLO | BMC HTTPS | Yes (inferred) | Inferred, not live-tested. |


## Cisco ACI https-keyring live run (2026-12-01 1:21–1:23 PM CST)

APIC simulator 6.2(3g), hostname `apic1`, single controller, no leaf switches (serial TEP-1-1). Out-of-band
management at the lab APIC address. The factory `default` key ring was a self-signed Cisco cert (`CN=APICNginx`,
RSA-2048, notAfter 2046-11-26). ACR database backup taken first (`backup-20261201-132114-pre-aci.db`).

The issued certificate is from the lab CA, RSA-4096, CN/SAN `apic1` plus the APIC management address. ACR policy
does not allow RSA-2048 without a flagged exception; APIC itself does not accept RSA-3072.

| Step | Result |
|---|---|
| deploy (factory `default` → new key ring + trustpoint v72) | PASS; TLS serial `7c84d3ac1ea4859e3f4edfe3e9b143d72341ff0a`, SHA-256 `7ee977ff23e82bda…`, CN=`apic1`; aaaLogin and SSH :22 still answered after NGINX restart |
| rollback (v72 → factory `default`) | PASS; TLS back to `CN=APICNginx`, SHA-256 `04bdce04024f8e4a…`; 443 and API returned |
| deploy again (rebind existing v72 key ring) | PASS; same v72 serial/SHA |
| renew-now | PASS; lab CA v73 issued as a new key ring `acr-aci-gui-20261201-v73`; TLS serial `2bdade112ab4a4d060e1fcce1b44af5882ab6796`, SHA-256 `2b2844c3ebda778e…`, notAfter 2026-12-31 1:23:12 PM CST |
| left in place | v73; management HTTPS and API answer; factory `default` key ring kept on the APIC but not in use |

**Simulator limits.** There are no leaf switches, so only the APIC's own NGINX restarts. A hardware fabric would
restart NGINX on every APIC and switch; treat that as a maintenance window. This simulator is a disposable fresh
build. The inferred API was close: `pkiTP` / `pkiKeyRing` / `commRsKeyRing` paths were correct. Fixes required
for a real run were the `APIC-challenge` header on writes, waiting for the new leaf after NGINX restarts (and
resetting the session), honoring `verify_port`, and rejecting RSA-3072.

## Cisco ACI further placements (2026-12-01, 1:30–2:21 PM CST)

Same APIC simulator 6.2(3g). ACR database backup taken first (`backup-20261201-133656-pre-aci2.db`). Starting leaf was lab-CA v73; a valid AD CS certificate was left serving at the end.

### Failure-safety (`https-keyring`)

| Case | Result |
|---|---|
| Expired leaf | PASS — refused before any change; 443 stayed on v73 |
| Wrong or incomplete issuing chain | PASS — refused before importing a trustpoint (an earlier build imported the CA first; that was fixed) |
| Key ring not created by ACR, including factory `default` | PASS — overwrite refused; 443 stayed on v73 |
| RSA-3072 leaf | PASS — key ring not uploaded (APIC has no `mod3072`); HTTPS bind refused because the ring is missing; 443 stayed on v73 |

SSH :22 stayed up in every case.

### `ca-trust` / `pki-tp`

| Step | Result |
|---|---|
| new / rotate / rollback of a named trustpoint (`acr-lab-trust`) | PASS; management HTTPS stayed on the then-current leaf |

LDAP-SSL, TACACS over TLS, and syslog TLS pick a CA from this fabric-wide store. ACR does not create AAA providers. The named trustpoint was left in place (and later referenced as the Client Certificate TP, with client-cert auth left disabled).

### `cert-auth-ca` (CA for X.509 / client-certificate admin login)

`commRsClientCertCA` uses RN `rsclientCertCA` and is written with `tDn` only (not `tnPkiTPName`).

| Step | Result |
|---|---|
| deploy / rotate / rollback | PASS; `clientCertAuthState` left disabled |
| enable `clientCertAuthState`, then rollback | PASS — enable took effect; password login still worked on this simulator; rolled back to disabled. Management HTTPS stayed up. |

### `user-cert` / `aaa-user-cert`

Cisco documents `aaaUserCert` as supporting **self-signed** user certificates only ("Certificates signed by a third party are not supported"). A CA-signed leaf failed with "unable to get local issuer certificate" even when that CA was already a `pkiTP`. ACR now refuses CA-signed user certs and points operators at `cert-auth-ca`.

| Step | Result |
|---|---|
| refuse a CA-signed leaf | PASS |
| new / rotate / rollback of a self-signed user cert on a local user | PASS |
| signature-based API login after attach | FAIL — HTTP 403 on the fingerprint/payload variants tried; the placement itself was not rolled back. Format of APIC signature auth was not verified. |

### AD CS (`adcs-lab`) on management HTTPS

RSA-4096, CN/SAN `apic1.ad.example.com`, template ACRDevice.

| Step | Result |
|---|---|
| issue | PASS (v74, then renew v76) |
| deploy / rollback / redeploy / renew-now | PASS after unused key rings and trustpoints were pruned (APIC caps: 8 key rings, 16 `pkiTP`). Adapter now prunes unused ACR-managed objects automatically. |
| rollback after renew | PASS — returned to the previous AD CS version (v74), not the earlier lab-CA v73 (expected: rollback restores the last deployed version) |

### Let's Encrypt staging (Route 53 DNS-01) on management HTTPS

ACME chains from Let's Encrypt do not include the self-signed trust anchor. APIC `pkiTP` import then fails with "Failed to split certificate chain". The same error hit both the ECDSA P-256 chain and the RSA-4096 chain until the missing root was supplied with `extra_ca_pem` = `(STAGING) Pretend Pear X1`. Self-signed lab CAs (RSA or ECC) import without that setting. Production Let's Encrypt needs `extra_ca_pem` = ISRG Root X1.

| Step | Result |
|---|---|
| issue ECDSA P-256 (`apic1.lab.example.com`) | PASS (v75) |
| deploy ECDSA P-256, no root | FAIL — `pkiTP` "Failed to split certificate chain"; auto-rolled back; previous leaf kept serving |
| deploy ECDSA P-256 with `extra_ca_pem` and `eccCurve=prime256v1` | PASS — first attempt failed (`secp256r1` rejected); after the mapping fix, key ring `acr-aci-le-20261201-v75` bound; TLS SHA-256 `471285988d1ccd…`, serial `2cff1beeaeed3626de68747923861bb405d1`. Management HTTPS then restored to AD CS v76. |
| issue RSA-4096 | PASS (v77) |
| deploy RSA-4096, no root | FAIL — same `pkiTP` split error; auto-rolled back; AD CS leaf kept serving |
| deploy / rollback / redeploy RSA-4096 with `extra_ca_pem` | PASS; TLS SHA-256 `1270f46bf0951500…`, serial `2cc4abb418d544dc5ae7e45675de04ccc9ec` |
| renew-now (v78) | PASS — issued and bound (SHA-256 `3d7498c57bb11354…`, serial `2c402be1892d262ed3201a419d46fc2226d6`); rollback then restored v77 |

### Left in place

AD CS v76, CN=`apic1.ad.example.com`, SHA-256 `287b4b5d23b97970…`, serial `300000002e06af00d8a44d436e00000000002e`, notAfter 2027-12-01 1:44:35 PM CST. Management HTTPS and SSH :22 answer. Factory `default` key ring kept on the APIC but not in use.

**Further fixes** on this pass: validate the issuance chain before importing a trustpoint; refuse expired / incomplete / foreign key rings; prune unused ACR key rings and trustpoints at the fabric caps; retry `aaaLogin` on HTTP 404/500/502/503 and disconnects; `commRsClientCertCA` RN and attributes; self-signed-only `aaaUserCert`; require a self-signed root (`extra_ca_pem` for ACME); map P-256 to `prime256v1`.

