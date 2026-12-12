# Installing ACR

Every installer gives the same layout: code plus a Python venv, a data directory (the SQLite DB, `master.key` and the web
TLS key, owner-only), a settings file copied from `.env.example`, and a service that runs `python -m app.main`
(web UI, API and scheduler). New installs start in **dry-run only** mode. The first admin password is written to
`<data>/initial_admin_password`. Re-running an installer upgrades the code and keeps data and settings.
The status of each method is in [TESTING-STATUS.md](TESTING-STATUS.md#installers).

Before you install, work through [REQUIREMENTS.md](REQUIREMENTS.md) (server, CA/DNS, IAM, device accounts) and open the
flows in [FIREWALL-REQUIREMENTS.md](FIREWALL-REQUIREMENTS.md).

## Fedora 45, RHEL 8+ (Alma, Rocky) and Ubuntu / Debian

Live-tested on Fedora 45, Rocky Linux 9.9, Rocky Linux 10.3 (SELinux enforcing) and Ubuntu 24.04. On RHEL / Rocky / Alma 9 the system Python is 3.9, so the installer installs and uses python3.12.

```sh
git clone https://github.com/firehuge/network-tools && cd network-tools/auto-certificate-renewal
sudo ./deploy/linux/install.sh            # --port 8443 --bind 0.0.0.0 by default
sudoedit /etc/acr/acr.env                 # ACME email, Route 53 zone, keys; then ACR_DRY_RUN_ONLY=false
sudo systemctl restart acr
sudo acr list                             # CLI (runs as the acr user)
```

- Paths: `/opt/acr` (code + venv), `/var/lib/acr` (data, 0700 acr), `/etc/acr/acr.env` (0640 root:acr).
- Python 3.11+ is required. On RHEL 8 the installer runs `dnf install python3.11` because the system python3 is 3.6.
  Ubuntu 22.04+, Debian 12+ and RHEL 9 use their own python3 (plus python3-venv).
- The systemd unit (`deploy/linux/acr.service`) is hardened: ProtectSystem=strict, no capabilities, writes only to
  the data dir, and @system-service syscalls only.
- FIPS hosts (RHEL with `fips=1`): see [FIPS-NIST.md](FIPS-NIST.md). The venv uses the system OpenSSL through `cryptography`.
- Unprivileged test install: `./deploy/linux/install.sh --user-mode --prefix ~/acr-test --port 18443 --bind 127.0.0.1`,
  then `~/acr-test/acr-web`. Remove it with `rm -rf ~/acr-test`.
- Uninstall: `sudo ./deploy/linux/install.sh --uninstall` (keeps data). Add `--purge` to delete data and settings.
- Host firewall: on RHEL / Fedora / Rocky, firewalld is on by default and blocks 8443/tcp from other machines. The installer
  tells you when that is the case and prints `firewall-cmd --permanent --add-port=8443/tcp && firewall-cmd --reload`.

## Containers (Podman or Docker)

```sh
cp .env.example .env && chmod 600 .env    # fill in
podman build -t localhost/auto-certificate-renewal:latest --build-arg BUILD_DATE=$(git log -1 --format=%cs) --build-arg GIT_SHA=$(git rev-parse --short HEAD) .
podman-compose up -d                      # or: docker compose up -d
```

- The image runs as uid 10001, publishes on 127.0.0.1:8443 by default (`ACR_PUBLISH`), and keeps data in the `acr-data` volume.
- **Prefer rootless Podman** on hosts with hand-built firewall rules or network namespaces. Rootless Podman uses
  user-mode networking and leaves the host's iptables, ip_forward and netns alone. Rootful Docker adds its own
  iptables chains and turns on ip_forward. Do not run Docker on a host whose firewall rules must stay unchanged.
- systemd: `deploy/podman/acr.container` is a Quadlet unit (read-only rootfs, no capabilities).
- Podman builds use OCI format, which ignores HEALTHCHECK. Add `--format docker` to keep it, or rely on the Quadlet HealthCmd.

## Windows Server 2019+ / Windows 10+

Install Python 3.11+ for all users (python.org) first. The installer downloads nothing.

```powershell
git clone https://github.com/firehuge/network-tools; cd network-tools/auto-certificate-renewal
powershell -ExecutionPolicy Bypass -File .\deploy\windows\install.ps1     # elevated
notepad C:\ProgramData\ACR\acr.env
Restart-ScheduledTask 'Auto-Certificate-Renewal'   # or reboot
& 'C:\Program Files\ACR\acr.cmd' list
```

- Paths: `C:\Program Files\ACR` (code + venv), `C:\ProgramData\ACR` (data and settings; ACL SYSTEM, Administrators and LOCAL SERVICE only).
- Runs as a startup scheduled task under `NT AUTHORITY\LOCAL SERVICE`, restarting every minute on failure. Adds
  firewall rule "ACR HTTPS" (Domain/Private profiles).
- Test without changing the system: `-Prefix $env:TEMP\acr-it -Data $env:TEMP\acr-it\data -NoService -Port 18443`.
- Uninstall: `install.ps1 -Uninstall` (keeps data). Add `-Purge` to delete it.
- A signed MSI is also published (PACKAGING.md). It lays the code down in `C:\Program Files\Auto-Certificate-Renewal`;
  then run `deploy\windows\install.ps1` from there, elevated (needs Python 3.11+ for all users; git is not needed).
  `msiexec /x` removes the task, firewall rule and code (data kept unless `PURGE=1`).
- PowerShell 5.1 strips double quotes inside arguments to native commands, so pass JSON settings as a file:
  `& 'C:\Program Files\ACR\acr.ps1' add-issuer lab localca --settings '@C:\temp\issuer.json'`.

## After install

1. Log in at `https://<host>:8443` as `admin` with the generated password, then change it.
2. Back up `master.key` (or move to `ACR_KEYSTORE=pkcs11`/`tpm`, see [KEY-STORAGE.md](KEY-STORAGE.md)) **separately** from the database.
3. Replace the self-signed web certificate: issue one with ACR and point `ACR_TLS_CERT`/`ACR_TLS_KEY` at it.

## Packages (DEB, RPM, MSI)
Signed packages and how to build and verify them: [PACKAGING.md](PACKAGING.md).

## Updating
`sudo acr update` (signed, with backup and automatic rollback), package managers, containers and MSPs: [UPDATING.md](UPDATING.md).
