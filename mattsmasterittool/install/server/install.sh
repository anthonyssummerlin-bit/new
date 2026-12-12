#!/usr/bin/env bash
# Matt's Master IT Tool (MMIT) Linux installer: Debian / Ubuntu (apt) and Fedora / RHEL / Rocky / Alma (dnf). No Docker needed.
#
#   Fresh install or upgrade (full: nginx TLS on 443, NTP + update helpers):
#     sudo MMIT_ACCEPT_LICENSE=yes bash install/server/install.sh
#   Custom port / side-by-side test install (no nginx, no system helpers, nothing shared with another install):
#     sudo bash install/server/install.sh --accept-license --standalone --port 18080 --prefix /opt/mmit-test --service mmit-test
#   Uninstall (keeps a copy of the data folder unless --purge-data):
#     sudo bash install/server/install.sh --uninstall --prefix /opt/mmit-test --service mmit-test [--purge-data]
#
# Options (each also has an environment variable):
#   --accept-license        MMIT_ACCEPT_LICENSE=yes   accept install/LEGAL_NOTICE.txt non-interactively
#   --bind ADDR             MMIT_BIND (127.0.0.1)      address uvicorn listens on (standalone: use 0.0.0.0 for LAN access)
#   --port N                MMIT_PORT (8080)           web app port
#   --prefix DIR            MMIT_PREFIX (/opt/mmit)    install folder (code + .venv + data/)
#   --purge-data                                       with --uninstall: delete data/ too (default keeps <prefix>.data-<date>)
#   --service NAME          MMIT_SERVICE (mmit)        systemd unit name
#   --skip-content          MMIT_SKIP_CONTENT=1        do not download compliance content now (fetch later in Compliance > Library)
#   --standalone            MMIT_STANDALONE=1          app only: no nginx, NTP/update helpers, backup cron or firewall changes
#   --uninstall                                        remove the service, unit and install folder
# The web app ALWAYS runs as the non-root system user "mmit". No root unit or sudoers rule points inside the install folder.
# Idempotent. Never deletes data on install/upgrade. Upgrades an old ITOps One install in /opt/itops -> /opt/mmit.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; SRC="$(cd "$HERE/../.." && pwd)"; STAMP=$(date +%Y%m%d-%H%M%S)
APP="${MMIT_PREFIX:-/opt/mmit}"; SVC="${MMIT_SERVICE:-mmit}"; PORT="${MMIT_PORT:-8080}"; BIND="${MMIT_BIND:-127.0.0.1}"
STANDALONE="${MMIT_STANDALONE:-0}"; SKIP_CONTENT="${MMIT_SKIP_CONTENT:-0}"; UNINSTALL=0; PURGE=0
while [ $# -gt 0 ]; do
  case "$1" in
    --accept-license) export MMIT_ACCEPT_LICENSE=yes ;;
    --bind) BIND="$2"; shift ;;
    --port) PORT="$2"; shift ;;
    --prefix) APP="$2"; shift ;;
    --purge-data) PURGE=1 ;;
    --service) SVC="$2"; shift ;;
    --skip-content) SKIP_CONTENT=1 ;;
    --standalone) STANDALONE=1 ;;
    --uninstall) UNINSTALL=1 ;;
    -h|--help) sed -n '2,24p' "$0"; exit 0 ;;
    *) echo "unknown option: $1 (see --help)"; exit 1 ;;
  esac; shift
done
[[ "$PORT" =~ ^[0-9]+$ ]] && [ "$PORT" -ge 1024 ] && [ "$PORT" -le 65535 ] || { echo "--port must be 1024-65535"; exit 1; }
[[ "$SVC" =~ ^[a-z0-9][a-z0-9_-]*$ ]] || { echo "--service must be lowercase letters, digits, - or _"; exit 1; }
case "$APP" in /opt/*|/srv/*|/usr/local/*) ;; *) echo "--prefix must be under /opt, /srv or /usr/local"; exit 1 ;; esac
APP="${APP%/}"; OLD=/opt/itops; UNIT=/etc/systemd/system/$SVC.service
# Shared system pieces (nginx site, NTP + update helpers, backup cron) belong only to the default full install.
SHARED=1; { [ "$STANDALONE" = 1 ] || [ "$SVC" != mmit ] || [ "$APP" != /opt/mmit ]; } && SHARED=0
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }

if [ "$UNINSTALL" = 1 ]; then
  echo "Uninstalling MMIT service '$SVC' from $APP"
  systemctl disable --now "$SVC" 2>/dev/null || true
  rm -f "$UNIT"; systemctl daemon-reload; systemctl reset-failed "$SVC" 2>/dev/null || true
  if [ "$SHARED" = 1 ]; then
    systemctl disable --now mmit-ntp.path mmit-update.path mmit-update.timer 2>/dev/null || true
    rm -f /etc/systemd/system/mmit-ntp.* /etc/systemd/system/mmit-update.* /etc/sudoers.d/mmit-ntp /etc/cron.d/mmit-backup
    rm -f /usr/local/sbin/mmit-ntp-apply /usr/local/sbin/mmit-update-apply; rm -rf /usr/local/lib/mmit-update
    rm -f /etc/nginx/sites-enabled/mmit /etc/nginx/sites-available/mmit /etc/nginx/conf.d/mmit.conf /etc/nginx/mmit-proxy-key.conf /etc/nginx/mmit-cac-ssl.conf
    command -v nginx >/dev/null && nginx -t 2>/dev/null && systemctl reload nginx 2>/dev/null || true
    systemctl daemon-reload
  fi
  if [ -d "$APP/data" ] && [ "$PURGE" != 1 ]; then mv "$APP/data" "$APP.data-$STAMP"; echo "Data kept at $APP.data-$STAMP (delete when not needed)"; fi
  rm -rf "$APP"
  # Remove the mmit user only when no other unit still runs as it and no other MMIT folder is owned by it.
  if id mmit &>/dev/null && ! grep -lsq '^User=mmit$' /etc/systemd/system/*.service && ! find /opt /srv /usr/local -maxdepth 1 -user mmit 2>/dev/null | grep -q .; then
    userdel mmit 2>/dev/null && echo "Removed system user mmit" || true
  fi
  echo "MMIT '$SVC' uninstalled."; exit 0
fi

if command -v apt-get >/dev/null; then PM=apt; elif command -v dnf >/dev/null; then PM=dnf; else echo "Unsupported OS: need apt-get or dnf"; exit 1; fi
echo "MMIT install: prefix=$APP service=$SVC port=$PORT bind=$BIND standalone=$STANDALONE package-manager=$PM"
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
# ---- legal notice (Apache-2.0 §§ 7–8) ----
ACCEPT_RECORD_DIR="${ACCEPT_RECORD_DIR:-$APP/data}" MMIT_DATA_DIR="${MMIT_DATA_DIR:-$APP/data}" \
  bash "$HERE/../accept_license.sh" || exit $?
export DEBIAN_FRONTEND=noninteractive
pkgs() { sed -e 's/#.*//' "$HERE/$PM-packages.txt" | awk -v want="$1" '$2==want{print $1}'; }
pkginstall() { if [ "$PM" = apt ]; then apt-get install -y "$@"; else dnf install -y "$@"; fi; }
if [ "$PM" = apt ]; then apt-get update -y; fi
if [ "$STANDALONE" = 1 ]; then pkginstall $(pkgs standalone)
else pkginstall $(pkgs required) $(pkgs standalone); fi
# Scan engine: nmap (discovery/-sV), Ansible (STIG/CIS remediation + agentless collection), OpenSCAP + SCAP Security Guide.
# Installed one by one so a package missing from a mirror (e.g. ssg-* on a minimal image) never aborts the install.
[ "$STANDALONE" = 1 ] || for p in $(pkgs optional); do
  pkginstall "$p" >/dev/null 2>&1 && echo "  installed $p" || echo "  (optional package $p not available — skipped)"
done
id mmit &>/dev/null || useradd --system --home-dir "$APP" --no-create-home --shell /usr/sbin/nologin mmit
mkdir -p "$APP/data"

# ---- migrate legacy ITOps One (/opt/itops, itops.service) ----
if [ "$SHARED" = 1 ] && [ -d "$OLD/data" ] && [ ! -f "$APP/data/itops.db" ]; then
  echo "Migrating $OLD/data -> $APP/data"
  systemctl stop itops 2>/dev/null || true
  [ -f "$OLD/data/itops.db" ] && sqlite3 "$OLD/data/itops.db" ".backup $OLD/data/pre-mmit-$STAMP.db" || true
  rsync -a "$OLD/data/" "$APP/data/"
  systemctl disable itops 2>/dev/null || true; rm -f /etc/systemd/system/itops.service
  rm -f /etc/nginx/sites-enabled/itops; rm -f /etc/cron.d/itops-backup
  mv "$OLD" "$OLD.pre-mmit-$STAMP"
  echo "Old install kept at $OLD.pre-mmit-$STAMP (delete when happy)."
fi
if [ "$SHARED" = 1 ] && [ -d /etc/ssl/itops ] && [ ! -d /etc/ssl/mmit ]; then mkdir -p /etc/ssl/mmit; cp -a /etc/ssl/itops/itops.crt /etc/ssl/mmit/mmit.crt; cp -a /etc/ssl/itops/itops.key /etc/ssl/mmit/mmit.key; fi

# ---- code (data/ untouched) ----
for d in app agent ansible; do rsync -a --delete --exclude '__pycache__' "$SRC/$d/" "$APP/$d/"; done
# Operator docs (help guide, UPGRADING) — keep in sync with the tree being installed
if [ -d "$SRC/docs" ]; then mkdir -p "$APP/docs"; rsync -a --delete "$SRC/docs/" "$APP/docs/"; fi
for f in VERSION; do [ -f "$SRC/$f" ] && cp "$SRC/$f" "$APP/$f" && cp "$SRC/$f" "$APP/data/$f" || true; done
date -u +%Y-%m-%d > "$APP/data/BUILD_DATE" || true
if command -v git >/dev/null && [ -d "$SRC/.git" ]; then git -C "$SRC" rev-parse --short HEAD > "$APP/data/DEPLOYED_COMMIT" 2>/dev/null || true; fi
cp "$SRC/install/requirements.txt" "$APP/"
mkdir -p "$APP/install"
rsync -a --delete --exclude '__pycache__' "$SRC/install/" "$APP/install/" || true
# Apache-2.0 license pack (LICENSE / NOTICE / THIRD_PARTY_LICENSES) at install root
for f in LICENSE NOTICE THIRD_PARTY_LICENSES SECURITY.md; do
  if [ -f "$SRC/$f" ]; then cp "$SRC/$f" "$APP/$f"; elif [ -f "$HERE/../../$f" ]; then cp "$HERE/../../$f" "$APP/$f"; fi
done
mkdir -p "$APP/install"
cp "$SRC/install/LEGAL_NOTICE.txt" "$APP/install/LEGAL_NOTICE.txt" 2>/dev/null || true
# ---- Python 3.10+ for the venv (RHEL / Rocky / Alma 9 ship python3 3.9: use the side-by-side python3.12 / 3.11) ----
py_ok() { command -v "$1" >/dev/null 2>&1 && "$1" -c 'import sys, venv, ensurepip; sys.exit(0 if sys.version_info >= (3, 10) else 1)' >/dev/null 2>&1; }
pick_py() { for c in ${MMIT_PYTHON:-} python3.13 python3.12 python3.11 python3.10 python3; do py_ok "$c" && { command -v "$c"; return 0; }; done; return 1; }
PY="$(pick_py || true)"
if [ -z "$PY" ] && [ "$PM" = dnf ]; then
  for c in python3.12 python3.11; do
    if dnf install -y "$c" >/dev/null 2>&1; then dnf install -y "$c-pip" >/dev/null 2>&1 || true; break; fi
  done
  PY="$(pick_py || true)"
fi
[ -n "$PY" ] || { echo "MMIT needs Python 3.10+ with venv (system python3 is $(python3 -V 2>&1)). Install python3.12 (or python3.11) and re-run, or set MMIT_PYTHON=/path/to/python3.x"; exit 1; }
echo "  python: $PY ($("$PY" -V 2>&1))"
# An older venv built on a too-old python (e.g. Rocky 9's 3.9) is rebuilt; data/ is never touched.
if [ -x "$APP/.venv/bin/python" ] && ! "$APP/.venv/bin/python" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' 2>/dev/null; then
  echo "  rebuilding $APP/.venv (was $("$APP/.venv/bin/python" -V 2>&1))"; rm -rf "$APP/.venv"
fi
[ -x "$APP/.venv/bin/pip" ] || "$PY" -m venv "$APP/.venv"
"$APP/.venv/bin/pip" install -q --upgrade pip
"$APP/.venv/bin/pip" install -q -r "$APP/requirements.txt" ldap3
chown -R mmit:mmit "$APP"; chmod 700 "$APP/data"

# ---- privileged nmap for SYN/OS scans without running MMIT as root ----
# A private copy with raw-socket file capabilities, executable only by the mmit group. The service's
# CapabilityBoundingSet keeps everything else from gaining any other privilege.
if [ "$STANDALONE" != 1 ] && command -v nmap >/dev/null; then
  mkdir -p "$APP/bin"; install -o root -g mmit -m 0750 "$(command -v nmap)" "$APP/bin/nmap"
  setcap cap_net_raw,cap_net_admin,cap_net_bind_service+eip "$APP/bin/nmap" && echo "  nmap capabilities: $(getcap "$APP/bin/nmap")"
fi
mkdir -p "$APP/data/ssg" "$APP/data/content" && chown -R mmit:mmit "$APP/data"

# ---- compliance content (non-fatal; works offline from $SRC/content or distro SSG) ----
# Online: SCAP Security Guide latest release + NIST 800-53r5/800-171r3 OSCAL + DISA CCI list.
# Offline: put scap-security-guide-*.zip, U_SRG-STIG_Library_*.zip and the NIST OSCAL JSON files in $SRC/content/.
# The full DISA STIG library (~400 MB) is fetched with MMIT_FETCH_STIG=1, or later from Compliance > Library.
if [ "$SKIP_CONTENT" != 1 ] && [ "$STANDALONE" != 1 ]; then
STEPS="ssg nist"; [ "${MMIT_FETCH_STIG:-0}" = 1 ] && STEPS="$STEPS stig"
OFF=""; [ -d "$SRC/content" ] && OFF="--offline $SRC/content"
( cd "$APP" && sudo -u mmit env ITOPS_DB="$APP/data/itops.db" timeout 1800 "$APP/.venv/bin/python" -m app.content_cli $STEPS $OFF ) || echo "  content fetch incomplete — use Compliance > Library to fetch or upload later"
else echo "  compliance content skipped — fetch later from Compliance > Library"; fi

# ---- systemd unit (always User=mmit) ----
sed -e "s#/opt/mmit#$APP#g" -e "s#--host 127.0.0.1 --port 8080#--host $BIND --port $PORT#" \
    -e "s#^Description=.*#Description=Matt's Master IT Tool (MMIT) [$SVC]#" "$HERE/mmit.service" > "$UNIT"
grep -q '^User=mmit$' "$UNIT" || { echo "unit must run as mmit"; exit 1; }
if command -v restorecon >/dev/null; then restorecon -R "$APP" 2>/dev/null || true; fi
if [ "$SHARED" = 1 ]; then
# ---- TLS + nginx + helpers (default full install only) ----
mkdir -p /etc/ssl/mmit
[ -f /etc/ssl/mmit/mmit.crt ] || openssl req -x509 -newkey rsa:3072 -nodes -days 825 -subj "/CN=$(hostname -f)" \
  -addext "subjectAltName=DNS:$(hostname -f),IP:$(hostname -I | awk '{print $1}')" -keyout /etc/ssl/mmit/mmit.key -out /etc/ssl/mmit/mmit.crt
chmod 600 /etc/ssl/mmit/mmit.key
# nginx snippets: proxy key (proves CAC headers came from this nginx) + optional client-cert verification
[ -f "$APP/data/cac_proxy_key" ] || { head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$APP/data/cac_proxy_key"; chown mmit:mmit "$APP/data/cac_proxy_key"; chmod 600 "$APP/data/cac_proxy_key"; }
printf 'proxy_set_header X-MMIT-Proxy-Key "%s";\n' "$(cat "$APP/data/cac_proxy_key")" > /etc/nginx/mmit-proxy-key.conf; chmod 640 /etc/nginx/mmit-proxy-key.conf; chgrp www-data /etc/nginx/mmit-proxy-key.conf 2>/dev/null || true
if [ -f /etc/ssl/mmit/cac-ca-bundle.pem ]; then printf 'ssl_client_certificate /etc/ssl/mmit/cac-ca-bundle.pem;\nssl_verify_client optional;\nssl_verify_depth 4;\n' > /etc/nginx/mmit-cac-ssl.conf
else : > /etc/nginx/mmit-cac-ssl.conf; fi
if [ -d /etc/nginx/sites-available ]; then
  sed "s#127.0.0.1:8080#127.0.0.1:$PORT#g" "$HERE/nginx-mmit.conf" > /etc/nginx/sites-available/mmit && ln -sf /etc/nginx/sites-available/mmit /etc/nginx/sites-enabled/mmit && rm -f /etc/nginx/sites-enabled/default
else sed "s#127.0.0.1:8080#127.0.0.1:$PORT#g" "$HERE/nginx-mmit.conf" > /etc/nginx/conf.d/mmit.conf; if command -v setsebool >/dev/null; then setsebool -P httpd_can_network_connect 1 || true; fi; fi
echo '30 1 * * * mmit mkdir -p /opt/mmit/data/backups && sqlite3 /opt/mmit/data/itops.db ".backup /opt/mmit/data/backups/mmit_$(date +\%F).db" && find /opt/mmit/data/backups -mtime +30 -delete' > /etc/cron.d/mmit-backup
# ---- time sync: chrony, driven from Settings > Time / NTP via a root path unit (default NIST + Google backup) ----
# root helper lives root-owned outside /opt/mmit (which the mmit web user owns), like mmit-update-apply
mkdir -p "$APP/data/ntp" && install -o root -g root -m 0755 "$HERE/mmit-ntp-apply" /usr/local/sbin/mmit-ntp-apply && rm -f "$APP/bin/mmit-ntp-apply"
chown mmit:mmit "$APP/data/ntp"
[ -f "$APP/data/ntp/desired.conf" ] || { printf 'primary time.nist.gov\nbackup time.google.com\n' > "$APP/data/ntp/desired.conf"; chown mmit:mmit "$APP/data/ntp/desired.conf"; }
cp "$HERE/mmit-ntp.path" "$HERE/mmit-ntp.service" /etc/systemd/system/
printf 'mmit ALL=(root) NOPASSWD: /usr/local/sbin/mmit-ntp-apply\n' > /etc/sudoers.d/mmit-ntp && chmod 440 /etc/sudoers.d/mmit-ntp && visudo -cf /etc/sudoers.d/mmit-ntp >/dev/null || rm -f /etc/sudoers.d/mmit-ntp
systemctl daemon-reload && systemctl enable --now chrony mmit-ntp.path >/dev/null 2>&1 || systemctl enable --now chronyd mmit-ntp.path >/dev/null 2>&1 || true
# Approved-update installer (root helper; the web app only writes a request file after an admin acknowledges the disclaimer)
install -o root -g root -m 0755 "$HERE/mmit-update-apply" /usr/local/sbin/mmit-update-apply
install -d -o root -g root -m 0755 /usr/local/lib/mmit-update
install -o root -g root -m 0644 "$APP/app/toolupdate.py" /usr/local/lib/mmit-update/toolupdate.py
install -o root -g root -m 0644 "$HERE/../keys/mmit-release-ed25519.pub" /usr/local/lib/mmit-update/mmit-release-ed25519.pub
install -o root -g root -m 0755 "$HERE/mmit-update-verify.py" /usr/local/lib/mmit-update/verify.py
mkdir -p "$APP/data/updates" && chown mmit:mmit "$APP/data/updates"
cp "$HERE/mmit-update.path" "$HERE/mmit-update.service" "$HERE/mmit-update.timer" /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now mmit-update.path mmit-update.timer >/dev/null 2>&1 || true
/usr/local/sbin/mmit-ntp-apply || echo "  NTP apply failed — check Settings > Time / NTP"
command -v ufw >/dev/null && ufw status | grep -q active && ufw allow out 123/udp >/dev/null 2>&1 || true
nginx -t && systemctl enable --now nginx >/dev/null 2>&1 && systemctl reload nginx
command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1 && { firewall-cmd -q --permanent --add-service=https --add-service=http; firewall-cmd -q --reload; } || true
command -v ufw >/dev/null && ufw status | grep -q active && { ufw allow 80/tcp; ufw allow 443/tcp; ufw allow 5514/udp; ufw allow 5514/tcp; ufw allow 2055/udp; ufw allow 6514/tcp; ufw allow 6343/udp; } || true

fi
systemctl daemon-reload && systemctl enable "$SVC" >/dev/null && systemctl restart "$SVC"
IP=$(hostname -I | awk '{print $1}'); code=000
# -L: on a fresh install /login redirects to /setup/first-admin (303 -> 200), so follow it
for i in $(seq 1 45); do code=$(curl -sL -o /dev/null -w "%{http_code}" "http://127.0.0.1:$PORT/login" || true); [ "$code" = 200 ] && break; sleep 2; done
echo "Health: http://127.0.0.1:$PORT/login -> HTTP $code; service $SVC: $(systemctl is-active "$SVC") as user $(ps -o user= -p "$(systemctl show -p MainPID --value "$SVC")" 2>/dev/null)"
if [ "$code" != 200 ]; then
  echo "ERROR: MMIT did not answer HTTP 200 on 127.0.0.1:$PORT/login. Last service log lines:"
  journalctl -u "$SVC" -n 25 --no-pager 2>/dev/null | tail -25 || true
  exit 1
fi
if [ "$SHARED" = 1 ]; then echo; echo "Matt's Master IT Tool is running at https://$IP/"
else echo; echo "Matt's Master IT Tool is running at http://$BIND:$PORT/ (standalone: put your own TLS proxy in front for production)"; fi
echo "Set Settings > Server URL (used in agent install commands) to https://$IP if it differs."
if [ -f "$APP/data/initial_admin_password.txt" ]; then
  echo "Demo seed password file: $APP/data/initial_admin_password.txt (chmod 600). Change passwords, then delete that file."
else
  echo "No default admin password is shipped. Open the UI and complete /setup/first-admin to create the platform admin."
fi
