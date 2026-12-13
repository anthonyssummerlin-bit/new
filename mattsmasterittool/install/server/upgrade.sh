#!/usr/bin/env bash
# Safe MMIT upgrade for Ubuntu server installs.
#   sudo MMIT_ACCEPT_LICENSE=yes bash install/server/upgrade.sh
# Preflight → backup DB+app → apply code → restart → health → rollback on failure.
# Never deletes /opt/mmit/data. Does not tag GitHub releases. Does not send telemetry.
set -euo pipefail
APP="${MMIT_APP:-/opt/mmit}"
HERE="$(cd "$(dirname "$0")" && pwd)"
SRC="$(cd "$HERE/../.." && pwd)"
STAMP=$(date +%Y%m%d-%H%M%S)
BACKUP_ROOT="${MMIT_UPGRADE_BACKUP_DIR:-$APP/data/backups/upgrade}"
HEALTH_URL="${MMIT_HEALTH_URL:-http://127.0.0.1:8080/login}"
HEALTH_TRIES="${MMIT_HEALTH_TRIES:-30}"
ROLLBACK_MARKER="$BACKUP_ROOT/last_upgrade_${STAMP}"

log() { echo "[upgrade $STAMP] $*"; }
# Live progress for About > Check for updates: only when the root helper (mmit-update-apply) passes MMIT_PROGRESS_FILE.
progress() {
  [ -n "${MMIT_PROGRESS_FILE:-}" ] || return 0
  local t="$MMIT_PROGRESS_FILE.$$.tmp"; rm -f "$t"
  ( set -C; printf '{"version":"%s","stage":"%s","percent":%s,"message":"%s","updated":%s,"ts":"%s","rolled_back":false}\n' \
      "${NEW_VER:-}" "$1" "$2" "$3" "$(date +%s)" "$(date -u +%FT%TZ)" > "$t" ) 2>/dev/null && chmod 644 "$t" && mv -f "$t" "$MMIT_PROGRESS_FILE" || rm -f "$t" 2>/dev/null || true
  return 0
}
die() { echo "[upgrade $STAMP] ERROR: $*" >&2; exit 1; }

if [ "$(id -u)" != 0 ]; then
  if [ "${MMIT_UPGRADE_ALLOW_NONROOT:-0}" = 1 ]; then
    log "WARNING: non-root test mode (MMIT_UPGRADE_ALLOW_NONROOT=1)"
  else
    echo "run with sudo"; exit 1
  fi
fi

# ---- preflight ----
log "preflight"
[ -d "$APP" ] || die "MMIT app dir missing: $APP (fresh install? use install/server/install.sh)"
[ -d "$APP/data" ] || die "data dir missing: $APP/data"
[ -f "$APP/data/itops.db" ] || die "database missing: $APP/data/itops.db"
[ -d "$SRC/app" ] || die "upgrade source missing app/: $SRC"
command -v systemctl >/dev/null || die "systemctl required"
command -v rsync >/dev/null || die "rsync required"
command -v sqlite3 >/dev/null || die "sqlite3 required"
command -v curl >/dev/null || die "curl required"

# Disk: need free space roughly size of DB + app (exclude venv/data)
DB_BYTES=$(stat -c%s "$APP/data/itops.db" 2>/dev/null || echo 0)
FREE_BYTES=$(df -B1 --output=avail "$APP/data" | tail -1 | tr -d ' ')
NEED=$(( DB_BYTES * 3 + 500000000 ))
[ "$FREE_BYTES" -gt "$NEED" ] || die "not enough free disk (have $FREE_BYTES need ~$NEED)"

# Integrity
IC=$(sqlite3 "$APP/data/itops.db" "PRAGMA integrity_check;" | head -1)
[ "$IC" = "ok" ] || die "SQLite integrity_check failed: $IC — refuse to upgrade; restore a known-good backup first"

# Record previous version
PREV_VER="unknown"
[ -f "$APP/data/VERSION" ] && PREV_VER=$(tr -d ' \n' < "$APP/data/VERSION")
[ -f "$SRC/VERSION" ] && NEW_VER=$(tr -d ' \n' < "$SRC/VERSION") || NEW_VER="unknown"
log "from $PREV_VER → $NEW_VER (source $SRC)"

# License acceptance for this tree (idempotent)
ACCEPT_RECORD_DIR="${ACCEPT_RECORD_DIR:-$APP/data}" MMIT_DATA_DIR="${MMIT_DATA_DIR:-$APP/data}" \
  bash "$HERE/../accept_license.sh" || die "license acceptance required (MMIT_ACCEPT_LICENSE=yes)"

mkdir -p "$BACKUP_ROOT"
# ---- backup ----
progress backing_up 45 "Backing up current installation"
log "backup DB + app snapshot → $ROLLBACK_MARKER"
mkdir -p "$ROLLBACK_MARKER"
sqlite3 "$APP/data/itops.db" ".backup '$ROLLBACK_MARKER/itops.db'"
# App code only (not data, not venv — restores code path on rollback)
tar -C "$APP" --exclude=data --exclude=.venv --exclude='__pycache__' -czf "$ROLLBACK_MARKER/app.tar.gz" .
printf '%s\n' "$PREV_VER" > "$ROLLBACK_MARKER/VERSION.prev"
printf '%s\n' "$STAMP" > "$ROLLBACK_MARKER/stamp"
ln -sfn "$ROLLBACK_MARKER" "$BACKUP_ROOT/last_successful_pre_upgrade" 2>/dev/null || true
# Keep pointer for this attempt
echo "$ROLLBACK_MARKER" > "$BACKUP_ROOT/IN_PROGRESS"

rollback() {
  local reason="${1:-upgrade failed}"
  log "ROLLBACK: $reason"
  systemctl stop mmit 2>/dev/null || true
  if [ -f "$ROLLBACK_MARKER/app.tar.gz" ]; then
    tar -C "$APP" -xzf "$ROLLBACK_MARKER/app.tar.gz"
  fi
  if [ -f "$ROLLBACK_MARKER/itops.db" ]; then
    cp -a "$ROLLBACK_MARKER/itops.db" "$APP/data/itops.db"
  fi
  if [ "${MMIT_UPGRADE_SKIP_CHOWN:-0}" != 1 ]; then chown -R mmit:mmit "$APP" 2>/dev/null || true; fi
  systemctl start mmit 2>/dev/null || true
  # best-effort health after rollback
  for i in $(seq 1 "$HEALTH_TRIES"); do
    code=$(curl -s -o /dev/null -w '%{http_code}' "$HEALTH_URL" || true)
    [ "$code" = 200 ] && break
    sleep 1
  done
  rm -f "$BACKUP_ROOT/IN_PROGRESS"
  echo "$ROLLBACK_MARKER" > "$BACKUP_ROOT/LAST_ROLLBACK"
  die "rolled back to pre-upgrade snapshot at $ROLLBACK_MARKER ($reason)"
}

trap 'rollback "unexpected error (exit $?)"' ERR

# ---- stop service for consistent apply ----
progress installing 70 "Extracting and applying update"
log "stop mmit"
systemctl stop mmit || true

# ---- apply (same paths as install.sh code sync) ----
log "apply code from $SRC"
for d in app agent ansible; do
  [ -d "$SRC/$d" ] || continue
  rsync -a --delete --exclude '__pycache__' "$SRC/$d/" "$APP/$d/"
done
# docs (help guide + UPGRADING) — non-fatal if absent
if [ -d "$SRC/docs" ]; then
  mkdir -p "$APP/docs"
  rsync -a --delete "$SRC/docs/" "$APP/docs/"
fi
cp "$SRC/install/requirements.txt" "$APP/" 2>/dev/null || true
# Keep install helpers available for e2e / operators (accept_license, upgrade.sh, ntp apply source)
if [ -d "$SRC/install" ]; then
  mkdir -p "$APP/install"
  rsync -a --delete --exclude '__pycache__' "$SRC/install/" "$APP/install/" || true
fi
# Approved-update installer units (root helper; requests come only from an admin click in About)
if [ "$(id -u)" = 0 ] && [ -f "$SRC/install/server/mmit-update-apply" ] && [ -d /etc/systemd/system ]; then
  # root-owned locations outside /opt/mmit (which belongs to the mmit user): the helper, its verifier and the pinned key
  mkdir -p "$APP/data/updates"; install -o root -g root -m 0755 "$SRC/install/server/mmit-update-apply" /usr/local/sbin/mmit-update-apply
  install -d -o root -g root -m 0755 /usr/local/lib/mmit-update
  install -o root -g root -m 0644 "$SRC/app/toolupdate.py" /usr/local/lib/mmit-update/toolupdate.py
  install -o root -g root -m 0644 "$SRC/install/keys/mmit-release-ed25519.pub" /usr/local/lib/mmit-update/mmit-release-ed25519.pub
  install -o root -g root -m 0755 "$SRC/install/server/mmit-update-verify.py" /usr/local/lib/mmit-update/verify.py
  rm -f "$APP/bin/mmit-update-apply"
  cp "$SRC/install/server/mmit-update.path" "$SRC/install/server/mmit-update.service" "$SRC/install/server/mmit-update.timer" /etc/systemd/system/
  systemctl daemon-reload && systemctl enable --now mmit-update.path mmit-update.timer >/dev/null 2>&1 || true
fi
# NTP root helper: root-owned /usr/local/sbin (never under mmit-owned /opt/mmit); unit + sudoers point there
if [ "$(id -u)" = 0 ] && [ -f "$SRC/install/server/mmit-ntp-apply" ] && [ -d /etc/systemd/system ]; then
  install -o root -g root -m 0755 "$SRC/install/server/mmit-ntp-apply" /usr/local/sbin/mmit-ntp-apply
  cp "$SRC/install/server/mmit-ntp.path" "$SRC/install/server/mmit-ntp.service" /etc/systemd/system/
  if [ -f /etc/sudoers.d/mmit-ntp ]; then
    printf 'mmit ALL=(root) NOPASSWD: /usr/local/sbin/mmit-ntp-apply\n' > /etc/sudoers.d/mmit-ntp.new && chmod 440 /etc/sudoers.d/mmit-ntp.new \
      && visudo -cf /etc/sudoers.d/mmit-ntp.new >/dev/null && mv /etc/sudoers.d/mmit-ntp.new /etc/sudoers.d/mmit-ntp || rm -f /etc/sudoers.d/mmit-ntp.new
  fi
  rm -f "$APP/bin/mmit-ntp-apply"
  systemctl daemon-reload >/dev/null 2>&1 || true
fi
for f in LICENSE NOTICE THIRD_PARTY_LICENSES VERSION SECURITY.md; do
  [ -f "$SRC/$f" ] && cp "$SRC/$f" "$APP/$f" || true
done
mkdir -p "$APP/install"
cp "$SRC/install/LEGAL_NOTICE.txt" "$APP/install/LEGAL_NOTICE.txt" 2>/dev/null || true

# venv deps
if [ "${MMIT_UPGRADE_SKIP_PIP:-0}" != 1 ]; then
  [ -x "$APP/.venv/bin/pip" ] || python3 -m venv "$APP/.venv"
  "$APP/.venv/bin/pip" install -q --upgrade pip
  "$APP/.venv/bin/pip" install -q -r "$APP/requirements.txt" ldap3
else
  log "skip pip (MMIT_UPGRADE_SKIP_PIP=1)"
fi

# Stamp identity
echo "$NEW_VER" > "$APP/data/VERSION"
date -u +%Y-%m-%d > "$APP/data/BUILD_DATE"
if command -v git >/dev/null && [ -d "$SRC/.git" ]; then
  git -C "$SRC" rev-parse --short HEAD > "$APP/data/DEPLOYED_COMMIT" 2>/dev/null || true
elif [ -f "$SRC/DEPLOYED_COMMIT" ]; then
  cp "$SRC/DEPLOYED_COMMIT" "$APP/data/DEPLOYED_COMMIT"
fi
if [ "${MMIT_UPGRADE_SKIP_CHOWN:-0}" != 1 ]; then chown -R mmit:mmit "$APP" 2>/dev/null || true; fi
chmod 700 "$APP/data" 2>/dev/null || true

# ---- start + health ----
progress restarting 90 "Restarting MMIT service"
log "start mmit (migrations run on boot)"
systemctl start mmit
ok=0
for i in $(seq 1 "$HEALTH_TRIES"); do
  code=$(curl -s -o /dev/null -w '%{http_code}' "$HEALTH_URL" || true)
  if [ "$code" = 200 ]; then ok=1; break; fi
  sleep 1
done
[ "$ok" = 1 ] || rollback "health check failed ($HEALTH_URL not 200 after ${HEALTH_TRIES}s)"

# Post integrity
IC2=$(sqlite3 "$APP/data/itops.db" "PRAGMA integrity_check;" | head -1)
[ "$IC2" = "ok" ] || rollback "post-upgrade integrity_check=$IC2"

trap - ERR
rm -f "$BACKUP_ROOT/IN_PROGRESS"
echo "$ROLLBACK_MARKER" > "$BACKUP_ROOT/LAST_OK"
log "SUCCESS $PREV_VER → $NEW_VER; pre-upgrade backup at $ROLLBACK_MARKER"
log "Login: $HEALTH_URL"
