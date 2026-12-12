# Device adapters

Generated from the code by `scripts/gen_adapters_doc.py`. Do not edit by hand. Evidence for each status is in [TESTING-STATUS.md](TESTING-STATUS.md); new placement vs rotate in place per binding is in [PLACEMENT.md](PLACEMENT.md).

Every adapter follows the same contract: preflight → install → read-back → bind → commit → verify (TLS leaf SHA-256 on the bound service) → management check. On any failure it rebinds the previous certificate. ACR keeps the last 2 ACR-made objects for rollback and never deletes objects it did not create (names start with `acr-`).

## ACR web UI (this server) (`acr-self`)

- Status: **live-verified**
- Bindings: `web-ui`
- Only the certificate on ACR's own HTTPS listener; a container behind a reverse proxy has nothing to swap (turned off there).
- New connections get the new certificate at once; browsers keep an open connection on the old one until they reconnect.
- The previous pair stays as fullchain.pem.bak / key.pem.bak; a failed swap is rolled back automatically.

## Apache httpd (Linux, SSH) (`apache`)

- Status: **live-verified**
- Bindings: `files`
- Credentials: username, password, private_key
- SSLCertificateFile -> settings.fullchain_path (Apache 2.4.8+ reads the chain from it), SSLCertificateKeyFile -> settings.key_path.
- Default reload is `systemctl reload apache2`; set reload_cmd to `sh -c 'apachectl configtest && systemctl reload httpd'` on RHEL.
- Reload uses sudo -n (grant NOPASSWD for the reload command only).

## Aruba AOS-CX (inferred, untested) (`aruba-cx`)

- Status: **inferred**
- Bindings: `https-server`
- Credentials: username, password
- UNTESTED: inferred from vendor documentation only; never run against a real device. Validate in a lab first.
- API version defaults to v10.09; set settings.api to match the firmware.
- AOS-CX also supports EST/ACME on the switch itself; ACR is the alternative when you want central DNS-01.
- Docs: https://developer.arubanetworks.com/aruba-aoscx/docs/certificate-management (AOS-CX REST certificates)
- Docs: https://www.arubanetworks.com/techdocs/AOS-CX/10.13/HTML/security_6300-6400/Content/Chp_PKI/PKI_cmds/cry-pki-cer-imp.htm (crypto pki certificate import)

## Check Point (Mgmt API) (inferred, untested) (`checkpoint`)

- Status: **inferred**
- Bindings: `server-certificate`
- Credentials: username, password, api_key
- UNTESTED: inferred from vendor documentation only; never run against a real device. Validate in a lab first.
- Covers server certificates for inbound HTTPS inspection. Gaia portal and Mobile Access portal certificates are not covered (no Management API call).
- install-policy runs only when settings.policy_package and settings.targets are set. Otherwise the change is published but not installed.
- Docs: https://sc1.checkpoint.com/documents/latest/APIs/#web/add-server-certificate
- Docs: https://sc1.checkpoint.com/documents/latest/APIs/#web/publish
- Docs: https://sc1.checkpoint.com/documents/latest/APIs/#web/install-policy

## Cisco ACI (APIC) (`cisco-aci`)

- Status: **live-verified**
- Bindings: `https-keyring`, `management`, `ca-trust`, `pki-tp`, `cert-auth-ca`, `user-cert`, `aaa-user-cert`
- Credentials: username, password
- Changing the HTTPS key ring or the client-certificate CA restarts NGINX on the APIC (and on fabric switches, if any). External management access drops briefly; the fabric data plane is not affected. Cisco says to do it in a maintenance window.
- Needs a local or remote APIC user with the 'admin' role, or a custom role with write access to the AAA (pkiext) and fabric communication policy (comm-<policy>) objects. Domain 'all'.
- settings.comm_policy picks the fabric management access policy (default 'default'). ACR does not change ports, TLS versions or ciphers on that policy.
- Key ring and trustpoint names: ACR uses the versioned object name for the key ring and acr-ca-<sha256[:12]> (or binding.name for ca-trust / cert-auth-ca) for the trustpoint (64 characters max, letters, digits, '_', '.', ':' and '-').
- The leaf key is sent as unencrypted PKCS#8 PEM inside the HTTPS request body (the APIC API has no encrypted-key import); keep verify_tls on with the APIC's current certificate pinned or trusted.
- APIC key rings accept RSA 1024/2048/4096 or ECC (prime256v1 / secp384r1 / secp521r1; P-256 is sent as prime256v1, not secp256r1). RSA-3072 is rejected before any key ring or HTTPS policy change. An APIC holds at most 8 key rings and 16 certificate authorities (pkiTP). ACR deletes unused ACR-managed objects (never 'default', the current HTTPS ring, or a trustpoint still referenced by a key ring or client-cert CA) before installing a new one, and refuses if the fabric is still full.
- APIC pkiTP import fails with 'Failed to split certificate chain' unless the PEM ends at a self-signed root. ACME chains often omit the trust anchor; give it with the extra_ca_pem device setting (Let's Encrypt staging: (STAGING) Pretend Pear X1; production: ISRG Root X1).
- ACR refuses to install an expired leaf, a chain that does not issue the leaf, or to overwrite a key ring it did not create (including the factory 'default' key ring).
- ca-trust imports the issuing chain as a fabric-wide pkiTP (Certificate Authority). LDAP-SSL, TACACS over TLS, and similar providers select a CA from this store; ACR does not create AAA providers.
- cert-auth-ca points commRsClientCertCA at that pkiTP. clientCertAuthState is left disabled unless binding.enable_client_cert is true, because enabling it can require a client certificate and lock out password login.
- user-cert attaches only the public leaf to a local user (binding.user, cert name binding.cert_name or the bundle name) for signature-based API auth (aaaUserCert). APIC accepts self-signed user certificates only; a CA-signed leaf is refused even when that CA is a pkiTP. The private key never leaves ACR. For CA-based HTTPS client-certificate login use cert-auth-ca.
- Live-tested on an APIC simulator (6.2(3g), single controller, no leaf switches, factory default self-signed key ring). A simulator has no fabric switches, so only the APIC NGINX instance restarts; treat a hardware fabric as a maintenance-window change.
- Docs: https://developer.cisco.com/docs/apic-rest-api-configuration-guide/configure-a-custom-certificate-for-cisco-aci-https-access/
- Docs: https://www.cisco.com/c/en/us/td/docs/dcn/aci/apic/all/apic-rest-api-configuration-guide/cisco-apic-rest-api-configuration-guide.pdf (management communication policy changes)
- Docs: https://registry.terraform.io/providers/CiscoDevNet/aci/latest/docs/resources/management_access_policy (commHttps / commRsKeyRing / commRsClientCertCA)
- Docs: https://registry.terraform.io/providers/CiscoDevNet/aci/latest/docs/resources/certificate_authority (pkiTP)
- Docs: https://www.cisco.com/c/en/us/td/docs/dcn/aci/apic/6x/security-configuration/cisco-apic-security-configuration-guide-62x/https-access-62x/enabling-certificate-based-authenticaion-using-nxos-cli.html
- Docs: https://www.cisco.com/c/en/us/td/docs/switches/datacenter/aci/apic/sw/4-x/rest-api-config/Cisco-APIC-REST-API-Configuration-Guide-411/Cisco-APIC-REST-API-Configuration-Guide-411_chapter_010.html (aaaUserCert signature auth)

## Cisco ASA (inferred, untested) (`cisco-asa`)

- Status: **inferred**
- Bindings: `ssl-trustpoint`
- Credentials: username, password, enable_password
- UNTESTED: inferred from vendor documentation only; never run against a real device. Validate in a lab first.
- Needs an SSH user at privilege 15; `terminal pager 0` is sent first.
- The ASA PKCS#12 import needs base64 text terminated by 'quit'. Older images need legacy (3DES) PKCS#12: set settings.legacy_p12=true.
- Rebinding the outside interface briefly resets AnyConnect/ASDM TLS sessions.
- Docs: https://www.cisco.com/c/en/us/td/docs/security/asa/asa-cli-reference/A-H/asa-command-ref-A-H/ca-cr-commands.html (crypto ca import pkcs12)
- Docs: https://www.cisco.com/c/en/us/td/docs/security/asa/asa-cli-reference/S/asa-command-ref-S/sa-shov-commands.html (ssl trust-point)

## Cisco IOS XE (`cisco-iosxe`)

- Status: **live-verified**
- Bindings: `https-server`
- Credentials: username, password, enable_password
- IOS XE 17.18 rejects ECDSA keys in PKCS#12 import (PKI-3-PKCS12_IMPORT_FAILURE); use key rsa3072 for this device (verified live).
- ACR imports a PKCS#12 bundle with `crypto pki import <tp> pkcs12 terminal` over SSH (PBES2/AES-256; legacy 3DES only if the device refuses it, logged as a crypto exception).
- The bundle carries only the issuing CA certificate (a full LE chain overflows the terminal paste buffer).
- Trustpoint names: ACR uses acr-<label>-<YYYYMMDD>-v<n>; IOS XE also names the key pair after the trustpoint.
- RESTCONF has no write model for PKI import in IOS XE 17.x, so SSH CLI is used.

## VMware ESXi host (inferred, untested) (`esxi`)

- Status: **inferred**
- Bindings: `files`
- Credentials: username, password, private_key
- UNTESTED: inferred from vendor documentation only; never run against a real device. Validate in a lab first.
- SSH must be enabled on the host. Set vCenter's certificate mode to 'custom' for this host, or VMCA renewals replace the certificate.
- Restarting hostd briefly disconnects the host from vCenter.
- Docs: https://techdocs.broadcom.com/us/en/vmware-cis/vsphere/vsphere/8-0/vsphere-security-8-0/securing-esxi-hosts/managing-certificates-for-esxi-hosts/replace-the-default-certificate-and-key-from-the-esxi-shell.html

## F5 BIG-IP (`f5`)

- Status: **live-verified**
- Bindings: `client-ssl`, `server-ssl`, `cert-references`, `httpd`
- Credentials: username, password
- BIG-IP has no built-in ACME client for traffic certificates (only via iRules/scripts or BIG-IP Next). ACR covers that.
- Uploaded files stay in /var/config/rest/downloads until removed; ACR removes them with util/bash (needs an Administrator role with tmsh/bash), or leaves them if bash is not allowed.
- Binding 'server-ssl' (BIG-IP's client certificate toward pool members): create=true makes a new profile from /Common/serverssl; otherwise cert/key/chain are swapped in place; rollback restores the previous cert/key/chain exactly (including a built-in pair such as default.crt + default.key) or deletes the ACR-created profile.
- Changing a client-ssl profile affects new connections on every virtual server using it, immediately.
- HA pairs: run ACR against the active unit and let config-sync carry the change (sync is not automated yet).
- Binding 'httpd' (alias 'management') is the Configuration utility / iControl REST certificate: the cert and key are staged under /config/httpd/conf/ssl.crt and ssl.key, sys httpd ssl-certfile and ssl-certkeyfile are pointed at them together, and httpd is restarted. Rollback restores the previous paths. If management HTTPS does not return, ACR restores the previous certificate (over SSH if REST is down) and restarts httpd. SSH is not changed.

## Fortinet FortiGate (`fortigate`)

- Status: **live-verified**
- Bindings: `admin-gui`, `sslvpn`, `ssl-ssh-profile`, `user-peer`
- Credentials: api_key
- FortiOS has its own ACME client (config system acme / 'Use Let's Encrypt'), but only HTTP-01 on port 80 of an interface and only for the GUI/SSL VPN certificate; no DNS-01, no wildcards, no pushing to other devices. ACR replaces that with central DNS-01.
- API users are bound to trusted hosts: add the ACR server's IP to the API user's trusthost list.
- Changes apply immediately (no commit). Rebinding admin-gui restarts the HTTPS admin service: the GUI drops for a few seconds.
- CA imports get automatic names (CA_Cert_N); ACR imports the chain root-first before the leaf and skips CAs already present.
- Binding 'user-peer' (PKI user / certificate auth): new placement creates an acr-* user peer trusting the issuing CA of the deployed certificate's chain (ca_level root for the top CA); rotation changes the CA of an existing peer; rollback restores the previous CA or deletes the ACR-created peer.
- Bindings 'admin-gui' and 'sslvpn' are single slots: a new placement and a rotation are the same change (previous certificate restored on rollback).
- FIPS-CC mode: FortiOS refuses a leaf whose root/intermediates are not present as CA certificates, and a leaf without Basic Constraints (the default AD CS policy module omits it on end-entity certs; use a policy module such as TameMyCerts to add CA:FALSE — see docs/ADCS.md). ACR checks this before changing anything; a root missing from the issued chain (ACME) can be given with the extra_ca_pem device setting. Non-critical CA:FALSE is accepted.
- API user profile (least privilege, docs/REQUIREMENTS.md): VPN read-write (certificates); Firewall custom 'Other' read-write for ssl-ssh-profile bindings; System custom 'Configuration' read-write only for the admin-gui binding; everything else none; trusted host = the ACR server /32.
- HA (FGCP): ACR changes only the primary (preflight refuses a secondary) and waits for the cluster configuration checksums to match after a change.
- Rebinding admin-gui also restarts the REST API (same HTTPS listener); ACR retries the read-back while it comes back.

## FortiManager (managed FortiGates) (inferred, untested) (`fortimanager`)

- Status: **inferred**
- Bindings: `admin-gui`
- Credentials: username, password, api_key
- UNTESTED: inferred from vendor documentation only; never run against a real device. Validate in a lab first.
- Needs settings.device (managed device name) and optionally settings.vdom (default root).
- Uses device-DB objects, so the change appears in the FortiManager revision history and can be reverted there.
- Docs: https://fndn.fortinet.net/index.php?/fortiapi/5-fortimanager/ (FortiManager JSON-RPC, requires FNDN login)
- Docs: https://docs.fortinet.com/document/fortimanager/7.4.0/administration-guide/ (Device Manager > Certificates)

## Cisco FTD (FDM) (`ftd`)

- Status: **live-verified**
- Bindings: `mgmt-web`
- Credentials: username, password
- FDM-managed only. FMC-managed FTDs need the FMC API (planned).
- Internal certificate objects become active only after a deploy; ACR deploys only when it created changes and no other pending changes exist.
- FDM's eval/no-license mode refuses some writes (for example creating local users); certificate objects worked in the lab.
- Remote access VPN and SSL decryption bindings are not automated yet.

## HAProxy (Linux, SSH) (`haproxy`)

- Status: **live-verified**
- Bindings: `files`
- Credentials: username, password, private_key
- The combined PEM is written with mode 600. Point `bind ... ssl crt <settings.pem_path>` at it once.
- Live-verified 2026-12-06 on lab-acr (198.51.100.236): HAProxy 2.8.30, combined PEM HTTPS on a custom port. RSA-2048 (flagged key exception), RSA-3072, ECDSA P-256 and P-384 all served. Runtime API (set ssl cert / commit ssl cert) and crt-list/SNI were not exercised; the adapter writes the crt file and reloads.
- Docs: https://docs.haproxy.org/2.8/configuration.html#5.1-crt
- Docs: https://docs.haproxy.org/2.8/management.html#9.3-set%20ssl%20cert (runtime API alternative)

## Dell iDRAC9 (Redfish) (inferred, untested) (`idrac`)

- Status: **inferred**
- Bindings: `web-server`
- Credentials: username, password
- UNTESTED: inferred from vendor documentation only; never run against a real device. Validate in a lab first.
- Needs iDRAC firmware with CustomCertificate (PKCS#12) import, 5.10+ / 6.x.
- The iDRAC reset takes the BMC (not the server) offline for about 3 minutes. Use a maintenance window.
- Docs: https://developer.dell.com/apis/2978/versions/7.xx/docs/0WhatsNew.md (iDRAC Redfish API)
- Docs: https://github.com/dell/iDRAC-Redfish-Scripting/blob/master/Redfish%20Python/ImportSslCertificateREDFISH.py

## Microsoft IIS (WinRM) (`iis`)

- Status: **live-verified**
- Bindings: `iis-site`
- Credentials: username, password
- Needs a WinRM HTTPS listener (5986) and a local or domain admin (or a delegated account with cert-store + HTTP.sys rights).
- Binding is per SNI host:port (sslFlags=1) or IP:port when binding.host is empty.
- The private key is imported non-exportable into the machine key store.

## HPE iLO 5/6 (Redfish) (inferred, untested) (`ilo`)

- Status: **inferred**
- Bindings: `web-server`
- Credentials: username, password
- UNTESTED: inferred from vendor documentation only; never run against a real device. Validate in a lab first.
- iLO generates the key, so ACR's own keystore modes do not apply. The certificate record shows key location 'device'.
- Not yet wired into the scheduler: the service would need a device-CSR flow (generate_csr -> issuer.sign_csr -> install).
- Docs: https://servermanagementportal.ext.hpe.com/docs/redfishservices/ilos/ilo6/ilo6_adaptation/#https-certificate (HpeHttpsCert)
- Docs: https://servermanagementportal.ext.hpe.com/docs/examples/redfishexamples/ (GenerateCSR / ImportCertificate)

## Juniper SRX (Junos) (inferred, untested) (`junos-srx`)

- Status: **inferred**
- Bindings: `web-management`
- Credentials: username, password, private_key
- UNTESTED: inferred from vendor documentation only; never run against a real device. Validate in a lab first.
- Uses `commit confirmed 5`: Junos rolls back by itself if ACR does not confirm within 5 minutes.
- The key is loaded from a temporary file in /var/tmp, which is deleted afterwards.
- Docs: https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/request-security-pki-local-certificate-load.html
- Docs: https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/statement/web-management-edit-system-services.html

## Kubernetes TLS Secret (cert-manager compatible) (`kubernetes`)

- Status: **live-verified**
- Bindings: `secret`
- Credentials: token, ca_pem
- Use a ServiceAccount token with a namespaced Role: create on secrets, plus get/update/delete limited (resourceNames) to the TLS Secret. delete is only used to undo a Secret ACR itself created.
- Give the cluster CA as the ca_pem credential so the API server certificate is verified.
- Set tls_port (and sni) so deploy checks the certificate the workload actually serves. Without it ACR only reads the Secret back.
- Controllers reload Secrets themselves (ingress-nginx within seconds). Pods that mount the Secret as a volume see the change after the kubelet sync period (often 60-90 s); raise the binding verify_wait if needed.
- Manual rollback after the run has ended is not possible (ACR does not keep the previous private key outside the run): redeploy the earlier version instead.
- Live-verified 2026-12-12 on Fedora-45-test (198.51.100.197): single-node k3s v1.37.3+k3s1 (Traefik off), nginx test workload on hostPort 9446 mounting the Secret, ServiceAccount token with a namespaced Role (create on secrets; get/update/delete only on the named Secret) and the cluster CA as ca_pem. 31/31 live checks: strict API TLS (missing or wrong CA and bogus token refused), update of a labelled placeholder to RSA-3072, renew to ECDSA P-384, update-rollback, forced mismatch detection, first-create and its rollback (refuses to delete a Secret changed since), labels/annotations/ownerReferences kept, served certificate changed on 9446 in about 60-90 s with no pod restart, and the token got 403 on other Secrets, other namespaces and pods. Not exercised: managed Kubernetes (EKS/AKS/GKE), ingress-nginx or Gateway API reloading by themselves, cert-manager coexistence, multi-node clusters and NetworkPolicy.
- Docs: https://kubernetes.io/docs/concepts/configuration/secret/#tls-secrets
- Docs: https://kubernetes.io/docs/reference/kubernetes-api/config-and-storage-resources/secret-v1/
- Docs: https://kubernetes.io/docs/reference/access-authn-authz/rbac/#referring-to-resources
- Docs: https://cert-manager.io/docs/usage/certificate/#target-secret

## MikroTik RouterOS (`mikrotik`)

- Status: **live-verified**
- Bindings: `www-ssl`, `api-ssl`
- Credentials: username, password
- RouterOS 7 has a built-in ACME client (/certificate enable-ssl-certificate) but only HTTP-01 on port 80 and only for itself.
- The SSH user needs the 'ssh', 'ftp' (SFTP), 'read', 'write' and 'policy' policies.
- Imported names: RouterOS appends _0 to the first certificate in a file; ACR renames it to the exact object name.

## NetApp ONTAP (inferred, untested) (`netapp-ontap`)

- Status: **inferred**
- Bindings: `cluster`, `svm`
- Credentials: username, password
- UNTESTED: inferred from vendor documentation only; never run against a real device. Validate in a lab first.
- Cluster binding needs a cluster admin. SVM binding needs an SVM admin with the security certificate role.
- ONTAP keeps old certificates until removed; ACR deletes the previous version only after verification.
- Docs: https://docs.netapp.com/us-en/ontap-restapi/ontap/post-security-certificates.html
- Docs: https://docs.netapp.com/us-en/ontap-restapi/ontap/patch-svm-svms-.html (certificate.uuid)
- Docs: https://docs.netapp.com/us-en/ontap-restapi/ontap/patch-cluster.html (certificate.uuid)

## NetScaler ADC (Citrix ADC) (inferred, untested) (`netscaler`)

- Status: **inferred**
- Bindings: `sslvserver`, `certkey-update`
- Credentials: username, password
- UNTESTED: inferred from vendor documentation only; never run against a real device. Validate in a lab first.
- certkey-update keeps one certkey name (settings.certkey) and rotates it in place, which is the usual NetScaler practice.
- Intermediates are linked with sslcertkey?action=link when settings.link_chain is true.
- Docs: https://developer-docs.netscaler.com/en-us/adc-nitro-api/current-release/configuration/ssl/sslcertkey
- Docs: https://developer-docs.netscaler.com/en-us/adc-nitro-api/current-release/configuration/system/systemfile
- Docs: https://developer-docs.netscaler.com/en-us/adc-nitro-api/current-release/configuration/ssl/sslvserver_sslcertkey_binding

## nginx (Linux, SSH) (`nginx`)

- Status: **live-verified**
- Bindings: `files`
- Credentials: username, password, private_key
- Point ssl_certificate at settings.fullchain_path and ssl_certificate_key at settings.key_path once; ACR then swaps the files.
- Runs `nginx -t` before reload; a failed test restores the .acr-prev files and reloads again.
- Reload uses sudo -n (grant NOPASSWD for the reload command only).

## Palo Alto PAN-OS / Panorama (`panos`)

- Status: **live-verified**
- Bindings: `ssl-tls-profile`, `management`, `gp-portal`, `gp-gateway`, `certificate-profile`, `cert-references`
- Credentials: api_key, username, password
- Certificate object names: 63 characters max on PAN-OS; ACR uses acr-<label>-<YYYYMMDD>-v<n> (31).
- Imported certificates and profile changes live in the candidate config: nothing is active until a commit (and on Panorama, a push).
- ACR commits only its own admin's changes (partial commit). Give ACR its own admin and API key.
- The admin role needs XML API: import, config, commit, op (and on Panorama: commit-all for pushes). Web UI is not needed.
- Binding 'ssl-tls-profile' rotates the certificate inside an existing profile (GlobalProtect / Captive Portal keep their references).
- Binding 'management' also points the management web UI/API at the profile (Device > Setup > Management > SSL/TLS Service Profile, or Panorama > Setup > Management). Rollback restores the previous profile reference, or the default certificate if there was none.
- Binding 'cert-references' finds every SSL/TLS service profile that uses the old certificate (binding.match_cert, then the object ACR last deployed) and moves all of them to the new one; profiles using other certificates are not touched. Management, GlobalProtect and Captive Portal follow their profiles.
- Binding 'gp-portal' / 'gp-gateway' (settings: portal or gateway name, name = SSL/TLS profile, create): points an existing GlobalProtect portal/gateway at an ACR-managed SSL/TLS service profile (new placement); later deploys rotate the certificate inside that profile. Rollback restores the previous profile reference and certificate. ACR never creates portals or gateways.
- Binding 'certificate-profile' (client-certificate auth, e.g. GlobalProtect): puts the certificate's issuing CA chain into the profile's CA list. create=true makes a new profile; match_ca lists CA entries to replace (an expiring CA/intermediate), and acr-ca-* entries from earlier deploys are replaced too (replace_acr). Other CA entries and their OCSP settings are kept; rollback restores the exact previous list.
- Modes: firewall (default), panorama (template + push, also for firewall management via template), panorama-local (Panorama's own certificate store and management).
- Panorama: the imported certificate lands in the template's Shared location; firewalls get it on the next template push.
- FIPS-CC mode (detected from show system info operational-mode, or settings.fips_cc): ACR checks RSA >= 2048 / ECDSA >= 256 and SHA-256+ signatures before any change, imports the CA chain root first, then the leaf as PEM with a PKCS#8 key encrypted with PBES2/AES-256. A root missing from the issued chain (ACME) can be given with settings.extra_ca_pem (ACR refuses before any change when it is missing). settings.import_format pem|pkcs12 overrides the leaf format; PAN-OS 11.1 FIPS-CC rejects pkcs12 outright.

## Netgate pfSense (`pfsense`)

- Status: **live-verified**
- Bindings: `webgui`
- Credentials: username, password
- No official REST API: ACR drives pfSense's own PHP certificate functions through the GUI's Execute PHP page (admin privilege 'WebCfg - Diagnostics: Command' required) or SSH.
- The ACME package (pfSense-pkg-acme) can renew certificates on the firewall itself, but only for pfSense. ACR keeps all devices on one central schedule.
- Rebinding the web GUI restarts it; the session drops for a few seconds.

## Simulated device (`simulated`)

- Status: **simulated**
- Bindings: `service`
- Test double: keeps certificates in memory only.

## Linux / PEM files over SSH (`ssh-files`)

- Status: **live-verified**
- Bindings: `files`
- Credentials: username, password, private_key
- Files are replaced in place after a .acr-prev backup; rollback restores the backup.
- The reload command runs with sudo -n when settings.sudo is true (passwordless sudo for that command only).

## Prisma Access / Strata Cloud Manager (inferred, untested) (`strata-cloud-manager`)

- Status: **inferred**
- Bindings: `folder`
- Credentials: client_id, client_secret, tsg_id
- UNTESTED: inferred from vendor documentation only; never run against a real device. Validate in a lab first.
- Use a service account with the 'Network Administrator' role on the TSG.
- A push is a job; ACR checks /sse/config/v1/jobs/<id> until it finishes.
- Docs: https://pan.dev/sase/api/auth/post-auth-v-1-oauth-2-access-token/
- Docs: https://pan.dev/access/api/prisma-access-config/post-sse-config-v-1-certificates-import/
- Docs: https://pan.dev/access/api/prisma-access-config/post-sse-config-v-1-config-versions-candidate-push/

## Tomcat / Java PKCS#12 keystore (SSH) (`tomcat`)

- Status: **live-verified**
- Bindings: `files`
- Credentials: username, password, private_key, keystore_password
- JKS keystores are not written. Java 9+ reads PKCS#12 natively; convert legacy JKS configs once with keytool -importkeystore.
- The keystore is built on ACR with AES-256/PBKDF2. Very old JREs (before 8u301) cannot read it; set settings.legacy_p12=true for them.
- The keystore alias is settings.alias (default acr) and must match certificateKeyAlias in server.xml, or omit the alias there so JSSE uses the only entry.
- Tomcat does not start as root: set settings.file_owner to the Tomcat service user (user or user:group) so the keystore is installed mode 600 and readable after the restart.
- settings.tls_port or binding.port / verify_port is the HTTPS connector (default 8443). A mismatch fails verify and rolls back.
- creds.keystore_password must match certificateKeystorePassword in server.xml. ACR replaces only the PKCS#12 file, not server.xml.
- Default reload_cmd is 'systemctl restart tomcat'; set it to the unit you actually run (for example systemctl restart acr-tomcat or tomcat10). Restart drops in-flight requests; JMX reloadSslHostConfigs can be used instead if you configure it.
- Live-verified 2026-12-06 on lab-acr (198.51.100.236): Apache Tomcat 10.1.62, OpenJDK 21, PKCS#12 HTTPS on a custom port. RSA-3072, ECDSA P-384 and P-521 (secp521r1) all served. P-521 works in Java/Tomcat; Chrome/Edge (BoringSSL) still reject P-521 server certs, so avoid it on browser-facing connectors. JMX reloadSslHostConfigs and settings.legacy_p12 were not exercised (modern PKCS#12 was accepted).
- Docs: https://tomcat.apache.org/tomcat-10.1-doc/ssl-howto.html
- Docs: https://tomcat.apache.org/tomcat-10.1-doc/config/http.html#SSL_Support_-_Certificate
- Docs: https://docs.oracle.com/en/java/javase/17/docs/specs/man/keytool.html (PKCS12 is the default keystore type since Java 9)

## Ubiquiti UniFi OS (simulated) (`unifi`)

- Status: **simulated**
- Bindings: `files`
- Credentials: username, password, private_key
- Not tested on real UniFi hardware (none available in the lab); verified against a Linux stand-in with the same file layout.
- Ubiquiti has no certificate API. SSH must be enabled on the console (Settings > Control Plane > Console > SSH).
- UniFi OS firmware updates can reset the certificate; ACR re-pushes on its next check when the served fingerprint differs.
- Restarting unifi-core logs out GUI sessions for about 30 seconds.

## VMware vCenter Server (inferred, untested) (`vcenter`)

- Status: **inferred**
- Bindings: `machine-ssl`
- Credentials: username, password
- UNTESTED: inferred from vendor documentation only; never run against a real device. Validate in a lab first.
- Replacing the machine SSL certificate restarts vCenter services (about 10 minutes of API/UI downtime). Use a maintenance window.
- The issuing root must be in the vCenter trusted roots first (root_cert is sent with the request).
- ACR waits up to settings.restart_wait seconds (default 900) before it checks the served certificate.
- Docs: https://developer.broadcom.com/xapis/vsphere-automation-api/latest/vcenter/api/vcenter/certificate-management/vcenter/tls/put/
- Docs: https://techdocs.broadcom.com/us/en/vmware-cis/vsphere/vsphere/8-0/vsphere-authentication-8-0/managing-certificates-with-the-vsphere-certificate-manager-utility.html

## VyOS (`vyos`)

- Status: **live-verified**
- Bindings: `https`
- Credentials: username, password
- VyOS has an ACME client for its own HTTPS service only (pki certificate <n> acme, HTTP-01). ACR handles any name via DNS-01.
- Changes are applied with commit; ACR also runs save so they survive a reboot (settings.save=false to skip).
- Binding 'https' turns on the VyOS HTTPS API service if it was off; only bind where that is wanted.
