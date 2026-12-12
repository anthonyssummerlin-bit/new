#!/usr/bin/env bash
# Auto-Certificate-Renewal installer for Fedora 45, RHEL/Rocky/Alma 8+ and Ubuntu 22.04+/Debian 12+.
#   sudo ./deploy/linux/install.sh                 # system install: /opt/acr, /var/lib/acr, /etc/acr, systemd unit
#   ./deploy/linux/install.sh --prefix DIR --user-mode --no-systemd   # unprivileged throwaway install (testing)
#   sudo ./deploy/linux/install.sh --uninstall [--purge]
# Idempotent: re-running upgrades the code and venv and keeps data, keys and settings.
# Never prints secrets. Generated passwords and keys are written to mode-600 files only.
set -euo pipefail
SRC="$(cd "$(dirname "$0")/../.." && pwd)"
PREFIX=/opt/acr DATA=/var/lib/acr ETC=/etc/acr SVC_USER=acr SYSTEMD=1 USER_MODE=0 PORT=8443 BIND=0.0.0.0 UNINSTALL=0 PURGE=0 PY=""
while [ $# -gt 0 ]; do case "$1" in
  --prefix) PREFIX=$2; shift;; --data) DATA=$2; shift;; --etc) ETC=$2; shift;; --port) PORT=$2; shift;; --bind) BIND=$2; shift;;
  --python) PY=$2; shift;; --no-systemd) SYSTEMD=0;; --user-mode) USER_MODE=1;; --uninstall) UNINSTALL=1;; --purge) PURGE=1;;
  -h|--help) sed -n 2,7p "$0"; exit 0;; *) echo "unknown option $1" >&2; exit 2;; esac; shift; done
if [ "$USER_MODE" = 1 ]; then
  [ "$PREFIX" = /opt/acr ] && { echo "--user-mode needs --prefix" >&2; exit 2; }
  [ "$DATA" = /var/lib/acr ] && DATA="$PREFIX/data"; [ "$ETC" = /etc/acr ] && ETC="$PREFIX/etc"; SVC_USER="$(id -un)"; SYSTEMD=0
elif [ "$(id -u)" != 0 ]; then echo "run as root (or use --user-mode --prefix DIR)" >&2; exit 1; fi
say() { printf 'acr-install: %s\n' "$*"; }

if [ "$UNINSTALL" = 1 ]; then
  if [ "$SYSTEMD" = 1 ] && command -v systemctl >/dev/null; then systemctl disable --now acr.service 2>/dev/null || true; rm -f /etc/systemd/system/acr.service; systemctl daemon-reload; fi
  rm -rf "$PREFIX"; rm -f /usr/local/bin/acr 2>/dev/null || true
  if [ "$PURGE" = 1 ]; then rm -rf "$DATA" "$ETC"; say "removed code, data and settings"
    # --purge also removes the service account this installer created (system installs only)
    if [ "$USER_MODE" = 0 ] && id "$SVC_USER" >/dev/null 2>&1 && ! pgrep -u "$SVC_USER" >/dev/null 2>&1; then
      userdel "$SVC_USER" 2>/dev/null && say "removed system user $SVC_USER" || true
    fi
  else say "removed code; kept $DATA and $ETC (use --purge to delete)"; fi
  exit 0
fi

. /etc/os-release 2>/dev/null || true
FAMILY=other
case " ${ID:-} ${ID_LIKE:-} " in *" debian "*|*" ubuntu "*) FAMILY=debian;; *" rhel "*|*" fedora "*|*" centos "*) FAMILY=rhel;; esac
pick_python() {
  for p in $PY python3.13 python3.12 python3.11 python3; do
    command -v "$p" >/dev/null 2>&1 && "$p" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' 2>/dev/null && { command -v "$p"; return; }
  done
}
PY=$(pick_python || true)
if [ -z "$PY" ] || ! "$PY" -m venv --help >/dev/null 2>&1 || ! "$PY" -c 'import ensurepip' 2>/dev/null; then
  [ "$USER_MODE" = 1 ] && { echo "need Python 3.11+ with venv (install python3-venv / python3.11) first" >&2; exit 1; }
  say "installing Python 3.11+ ($FAMILY)"
  case $FAMILY in
    debian) apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q python3 python3-venv openssl ;;
    rhel) dnf install -y -q python3.11 openssl || dnf install -y -q python3.12 openssl ;;
    *) echo "unsupported OS: install Python 3.11+ and re-run with --python" >&2; exit 1 ;;
  esac
  PY=$(pick_python)
fi
say "python: $PY ($("$PY" -V 2>&1))"

if [ "$USER_MODE" = 0 ] && ! id "$SVC_USER" >/dev/null 2>&1; then
  useradd --system --home-dir "$DATA" --shell /usr/sbin/nologin "$SVC_USER" 2>/dev/null || useradd -r -d "$DATA" -s /sbin/nologin "$SVC_USER"
  say "created system user $SVC_USER"
fi
umask 027
mkdir -p "$PREFIX" "$DATA" "$ETC"
chmod 700 "$DATA"; chmod 750 "$ETC"
# code: replace app/ atomically-ish, keep venv
rm -rf "$PREFIX/app.new"; cp -a "$SRC/app" "$PREFIX/app.new"; rm -rf "$PREFIX/app.old"
[ -d "$PREFIX/app" ] && mv "$PREFIX/app" "$PREFIX/app.old"; mv "$PREFIX/app.new" "$PREFIX/app"; rm -rf "$PREFIX/app.old"
cp "$SRC/requirements.txt" "$PREFIX/"
BUILD_DATE=$(git -C "$SRC" log -1 --format=%cs 2>/dev/null || date +%F); GIT_SHA=$(git -C "$SRC" rev-parse --short HEAD 2>/dev/null || echo unknown)
# packages (RPM/DEB/MSI) have no .git: they ship BUILD_INFO with ACR_BUILD_DATE / ACR_GIT_SHA
[ -f "$SRC/BUILD_INFO" ] && { BUILD_DATE=$(sed -n 's/^ACR_BUILD_DATE=//p' "$SRC/BUILD_INFO"); GIT_SHA=$(sed -n 's/^ACR_GIT_SHA=//p' "$SRC/BUILD_INFO"); }
[ -x "$PREFIX/venv/bin/python" ] || "$PY" -m venv "$PREFIX/venv"
"$PREFIX/venv/bin/pip" install -q --upgrade pip >/dev/null
"$PREFIX/venv/bin/pip" install -q -r "$PREFIX/requirements.txt"
find "$PREFIX/app" -name __pycache__ -prune -exec rm -rf {} + 2>/dev/null || true

ENVF="$ETC/acr.env"
if [ ! -f "$ENVF" ]; then
  sed -e "s#^ACR_PUBLISH=.*#ACR_BIND=$BIND\nACR_PORT=$PORT#" -e "s#^\# ACR_TLS_CERT=.*#ACR_TLS_CERT=$DATA/tls/fullchain.pem#" \
      -e "s#^\# ACR_TLS_KEY=.*#ACR_TLS_KEY=$DATA/tls/key.pem#" -e "s#^ACR_SECURE_COOKIES=.*#ACR_SECURE_COOKIES=true#" "$SRC/.env.example" > "$ENVF"
  printf 'ACR_DATA_DIR=%s\n' "$DATA" >> "$ENVF"
  say "wrote $ENVF (dry-run only until you change ACR_DRY_RUN_ONLY)"
fi
printf 'ACR_BUILD_DATE=%s\nACR_GIT_SHA=%s\n' "$BUILD_DATE" "$GIT_SHA" > "$ETC/build.env"
chmod 600 "$ENVF"; chmod 644 "$ETC/build.env"
# first-start HTTPS: self-signed P-384 cert for the ACR web UI (replace it with an ACR-issued cert later)
if [ ! -f "$DATA/tls/key.pem" ]; then
  mkdir -p "$DATA/tls"; chmod 700 "$DATA/tls"
  "$PREFIX/venv/bin/python" - "$DATA/tls" <<'PY'
import datetime, os, socket, sys
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
d = sys.argv[1]; k = ec.generate_private_key(ec.SECP384R1()); h = socket.getfqdn()
n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, h)]); now = datetime.datetime.now(datetime.timezone.utc)
c = (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key()).serial_number(x509.random_serial_number())
     .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=397))
     .add_extension(x509.SubjectAlternativeName([x509.DNSName(h), x509.DNSName("localhost")]), False).sign(k, hashes.SHA384()))
os.umask(0o077)
open(os.path.join(d, "key.pem"), "wb").write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
open(os.path.join(d, "fullchain.pem"), "wb").write(c.public_bytes(serialization.Encoding.PEM))
PY
  say "generated a self-signed web certificate in $DATA/tls"
fi
DROP=""; [ "$USER_MODE" = 0 ] && DROP="[ \"\$(id -u)\" = 0 ] && [ \"\${1:-}\" != update ] && exec runuser -u $SVC_USER -- \"\$0\" \"\$@\""
cat > "$PREFIX/acr" <<W
#!/bin/sh
# runs the CLI as the service user so files in the data dir keep the right owner
$DROP
set -a; . "$ETC/acr.env"; . "$ETC/build.env"; set +a
cd "$PREFIX" && exec "$PREFIX/venv/bin/python" -m app.cli "\$@"
W
cat > "$PREFIX/acr-web" <<W
#!/bin/sh
set -a; . "$ETC/acr.env"; . "$ETC/build.env"; set +a
cd "$PREFIX" && exec "$PREFIX/venv/bin/python" -m app.main
W
chmod 755 "$PREFIX/acr" "$PREFIX/acr-web"
if [ "$USER_MODE" = 0 ]; then
  chown -R root:"$SVC_USER" "$PREFIX" "$ETC"; chown -R "$SVC_USER":"$SVC_USER" "$DATA"; chmod 640 "$ENVF"
  ln -sf "$PREFIX/acr" /usr/local/bin/acr
fi
if [ "$SYSTEMD" = 1 ] && command -v systemctl >/dev/null; then
  sed -e "s#@PREFIX@#$PREFIX#g" -e "s#@DATA@#$DATA#g" -e "s#@ETC@#$ETC#g" -e "s#@USER@#$SVC_USER#g" "$SRC/deploy/linux/acr.service" > /etc/systemd/system/acr.service
  systemctl daemon-reload; systemctl enable --now acr.service
  say "service acr.service enabled and started (https://$(hostname -f 2>/dev/null || hostname):$PORT)"
  [ -f "$DATA/initial_admin_password" ] || sleep 3
  say "first login: user admin, password in $DATA/initial_admin_password (root-readable only)"
fi
if [ "$SYSTEMD" = 1 ] && command -v systemctl >/dev/null; then
  # RHEL / Fedora / Rocky run firewalld by default and block the web port until it is opened.
  if systemctl is-active --quiet firewalld 2>/dev/null; then
    if firewall-cmd -q --query-port="$PORT/tcp" 2>/dev/null; then say "firewalld: $PORT/tcp is open"
    else say "firewalld is active and blocks $PORT/tcp from other machines. Open it with: firewall-cmd --permanent --add-port=$PORT/tcp && firewall-cmd --reload"; fi
  elif command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
    ufw status 2>/dev/null | grep -qE "^$PORT(/tcp)?[[:space:]]+ALLOW" || say "ufw is active. Open the web port with: ufw allow $PORT/tcp"
  fi
fi
say "installed $GIT_SHA ($BUILD_DATE) to $PREFIX; data $DATA; settings $ENVF"
