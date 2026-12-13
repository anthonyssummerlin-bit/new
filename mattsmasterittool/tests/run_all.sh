#!/bin/bash
# Run every e2e suite + page crawl against an isolated temp DATA_DIR and this script's own uvicorn.
# NEVER points ITOPS_DB / E2E_DB at /opt/mmit/data (or any MMIT_LIVE_DATA_DIR).
# Suites may PASS (rc=0), SKIP (rc=0 + "SKIP …"), or FAIL (rc!=0). Summary at end.
set -u
R="$(cd "$(dirname "$0")/.." && pwd)"; cd "$R"
T=${MMIT_TEST_DIR:-}
OWNED_TMP=0
if [ -z "$T" ]; then
  T=$(mktemp -d /tmp/mmit-e2e-XXXXXX); OWNED_TMP=1
fi
case "$(realpath -m "$T")" in
  /opt/mmit/data|/opt/mmit/data/*)
    echo "MMIT isolation: MMIT_TEST_DIR=$T resolves under /opt/mmit/data — refuse to run" >&2
    exit 2
    ;;
esac
mkdir -p "$T/ntp" "$T/cfgfx" "$T/pdufx" "$T/s3stub" "$T/cloudstub"
export MMIT_TEST_DIR=$T MMIT_E2E=1 MMIT_REQUIRE_ISOLATED=1
export MMIT_PWFILE=$T/initial_admin_password.txt
export E2E_NTP_DIR=$T/ntp E2E_CFG_DIR=$T/cfgfx
export ITOPS_CFG_FIXTURE_DIR=${ITOPS_CFG_FIXTURE_DIR:-$T/cfgfx}
# Isolated harness must not inherit ITOPS_P4=0 / ITOPS_SCANNER=0 from a parent shell
export ITOPS_P4=1 ITOPS_SCANNER=1 ITOPS_RUNNER=1
export ITOPS_POLLER=${ITOPS_POLLER:-0}
export ITOPS_DB=$T/itops.db E2E_DB=$T/itops.db
export ITOPS_CLOUD_STUB_DIR=${ITOPS_CLOUD_STUB_DIR:-$T/cloudstub}
export ITOPS_CLOUD_STUB=1
export ITOPS_CFG_S3_STUB=${ITOPS_CFG_S3_STUB:-$T/s3stub}
export ITOPS_SSVC_STUB_DIR=${ITOPS_SSVC_STUB_DIR:-$T/ssvcstub}
# Full public NIST OSCAL content (tests/fetch_test_content.sh) when cached; else the small bundled fixtures
# (then e2e_grc / e2e_conmon skip with the reason, because PE bulk + inheritance need the real MODERATE baseline).
_TC=${MMIT_TEST_CONTENT:-$HOME/mmit-test-content}
if [ -z "${E2E_CONTENT:-}" ] && [ -s "$_TC/nist/NIST_SP-800-53_rev5_catalog.json" ]; then export E2E_CONTENT=$_TC/nist; fi
export E2E_CONTENT=${E2E_CONTENT:-$R/tests/fixtures/nist}
echo "content: $E2E_CONTENT"
export PYTHONPATH=.
# Ensure every e2e process auto-patches httpx for CSRF (suites that never import isolation).
SITE_CSRF="$T/site-csrf"
mkdir -p "$SITE_CSRF"
cp -f "$R/tests/mmit_sitecustomize.py" "$SITE_CSRF/sitecustomize.py"
export PYTHONPATH="$SITE_CSRF:$PYTHONPATH"
export MMIT_LIVE_DATA_DIR=${MMIT_LIVE_DATA_DIR:-/opt/mmit/data}

# Free collector ports so we never collide with a live MMIT on the same host
pick_udp() { .venv/bin/python -c 'import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind(("127.0.0.1",0));print(s.getsockname()[1]);s.close()'; }
pick_tcp() { .venv/bin/python -c 'import socket;s=socket.socket(socket.AF_INET,socket.SOCK_STREAM);s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(("127.0.0.1",0));print(s.getsockname()[1]);s.close()'; }
export ITOPS_SYSLOG_PORT=$(pick_udp)
export ITOPS_SYSLOG_TLS_PORT=$(pick_tcp)
export ITOPS_NETFLOW_PORT=$(pick_udp)
export ITOPS_SFLOW_PORT=$(pick_udp)
export E2E_SYSLOG=127.0.0.1:$ITOPS_SYSLOG_PORT
export E2E_SYSLOG_TLS=127.0.0.1:$ITOPS_SYSLOG_TLS_PORT
export E2E_NETFLOW=127.0.0.1:$ITOPS_NETFLOW_PORT
export E2E_SFLOW=127.0.0.1:$ITOPS_SFLOW_PORT
# e2e_update_check: a local stub stands in for the GitHub Releases API (the server under test never calls GitHub)
export E2E_UPDATE_STUB_PORT=$(pick_tcp)
export MMIT_UPDATE_API=http://127.0.0.1:$E2E_UPDATE_STUB_PORT
# SNMP sim only when something actually answers (do not default to a dead 1161)
if [ -z "${E2E_SNMP_SIM:-}" ]; then
  if .venv/bin/python -c "import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(0.3);s.sendto(b'\\x30\\x00',('127.0.0.1',1161));s.recvfrom(64)" 2>/dev/null; then
    export E2E_SNMP_SIM=127.0.0.1:1161
  else
    unset E2E_SNMP_SIM || true
  fi
fi
echo "collectors: syslog=$E2E_SYSLOG tls=$E2E_SYSLOG_TLS netflow=$E2E_NETFLOW sflow=$E2E_SFLOW snmp_sim=${E2E_SNMP_SIM:-none}"

.venv/bin/python -c "from tests.isolation import require_isolated; require_isolated(); print('isolation armed', '$T')"

bash tests/dev_server.sh
for i in $(seq 1 90); do
  [ -s "$MMIT_PWFILE" ] && [ "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8811/login)" = 200 ] && break
  sleep 1
done
if [ ! -s "$MMIT_PWFILE" ]; then
  echo "MMIT isolation: test server failed to write password file under $T" >&2
  pkill -f "uvicorn app.main:app --port 8811" 2>/dev/null || true
  exit 2
fi
# Isolated defaults: approvals off; clear MSP alert sinks so suites that refuse sinks stay green
.venv/bin/python - <<PY
import sqlite3, os
c=sqlite3.connect(os.environ["E2E_DB"])
c.execute("INSERT INTO settings(k,v) VALUES('approvals_enforce','off') ON CONFLICT(k) DO UPDATE SET v='off'")
for k in ("webhook_url","splunk_hec_url","smtp_host","alert_emails","sms_hook_url","oncall_webhook_url"):
    c.execute("INSERT INTO settings(k,v) VALUES(?, '') ON CONFLICT(k) DO UPDATE SET v=''", (k,))
try: c.execute("UPDATE webhooks SET active=0")
except Exception: pass
c.commit()
PY

SUITES="e2e_isolation_guard e2e_nav e2e_monlist e2e_cfgstore e2e_netcfg_auth e2e_cfgcopy e2e_projects_tenancy e2e_cloud_tenancy e2e_finance_tenancy e2e_setup_assign e2e_poam e2e_netcfg_edit e2e_vendors e2e_fwretrieve e2e_oncall_tenancy e2e_test e2e_p3 e2e_lib e2e_snmp e2e_tc e2e_forms e2e_remed e2e_cis e2e_netcfg e2e_fwrules e2e_syslog e2e_kb e2e_oncall e2e_pam e2e_backups e2e_status e2e_topo e2e_dcim e2e_ntp e2e_grc e2e_conmon e2e_approvals e2e_tenancy e2e_tenancy_foundation e2e_sso e2e_vulnscan e2e_selfbackup e2e_licenses e2e_flows e2e_siemx e2e_dcimx e2e_ipamx e2e_sbom e2e_mobile e2e_lists e2e_stigview e2e_mir e2e_stigview_rules e2e_lifecycle e2e_stig_carry e2e_stig_official_import e2e_device_remed_loop e2e_guided_ux e2e_tenancy_kb e2e_tenancy_status_backups e2e_siteinfo e2e_ipsec e2e_certs_tenancy e2e_eol_dashboard e2e_setup_checklist e2e_customer_report e2e_update_check e2e_cve_posture e2e_security e2e_csrf_smoke e2e_upload_limits e2e_login_form_body e2e_browser_forms e2e_mfa_enforce e2e_snmpv3 e2e_hw_os_eol e2e_custdir e2e_vuln_scan_opt_in e2e_contacts_global e2e_cis_attest e2e_ux_polish e2e_itil_change e2e_authz_matrix e2e_ux_polish2 e2e_norole_portal e2e_tenant_operator_flow e2e_alert_scope e2e_harden e2e_bod2604 e2e_remedpolicy e2e_logretention e2e_auditlog e2e_bod2602 e2e_cisextras e2e_timezone e2e_evidencepkg e2e_apiread e2e_tbm e2e_assetprop e2e_certauto e2e_netpatch_browser e2e_update_progress_browser e2e_ui_redesign_browser"
fail=0; pass_n=0; skip_n=0; fail_n=0
for s in ${@:-$SUITES}; do
  if ! .venv/bin/python -c "from tests.isolation import require_isolated; require_isolated()"; then
    echo "$s: FAIL BLOCKED by live-data guard"; fail=1; fail_n=$((fail_n+1)); continue
  fi
  # Re-clear sinks before suites that refuse them (e2e_test may re-set webhook_url)
  case "$s" in
    e2e_licenses|e2e_sbom|e2e_vendors|e2e_oncall_tenancy|e2e_alert_scope)
      .venv/bin/python -c "import sqlite3,os;c=sqlite3.connect(os.environ['E2E_DB']);
[c.execute(\"INSERT INTO settings(k,v) VALUES(?, '') ON CONFLICT(k) DO UPDATE SET v=''\",(k,)) for k in ('webhook_url','splunk_hec_url','smtp_host','alert_emails','sms_hook_url','oncall_webhook_url')];
c.commit()" ;;
  esac
  out=$(.venv/bin/python tests/$s.py http://127.0.0.1:8811 2>&1); rc=$?
  skip_line=$(echo "$out" | grep -E '^SKIP ' | tail -1 || true)
  # Whole-suite skip: skip() exits 0 after printing SKIP and typically has few/no PASS lines, or explicitly skipped before work.
  # Optional mid-suite NOTE/SKIP (e.g. Postgres) with an ALL/PHASE3 finale still counts as PASS.
  finale=$(echo "$out" | tail -1)
  if [ -n "$skip_line" ] && [ "$rc" = 0 ] && ! echo "$finale" | grep -qE 'ALL |PHASE3 |OK$|PASS$'; then
    skip_n=$((skip_n+1))
    echo "$s: SKIP $(echo "$skip_line" | sed 's/^SKIP //' | cut -c1-100)"
  elif [ "$rc" = 0 ]; then
    pass_n=$((pass_n+1))
    echo "$s: PASS $(echo "$out" | grep -c PASS) asserts | $(echo "$finale" | cut -c1-100)"
  else
    fail=1; fail_n=$((fail_n+1))
    echo "$s: FAIL rc=$rc $(echo "$out" | grep -c PASS) pass | $(echo "$finale" | cut -c1-120)"
    echo "$out" | grep -v '^PASS' | tail -6 | sed 's/^/    | /' | cut -c1-240
  fi
done
# Unit tests (tests/test_*.py): each gets its own throwaway DB under the isolated dir.
if [ -z "${1:-}" ] || [ "${MMIT_UNIT:-}" = 1 ]; then
  for f in tests/test_*.py; do
    b=$(basename "$f" .py)
    out=$(PYTHONPATH=. MMIT_TEST_DIR=$T ITOPS_DB=$T/unit_$b.db E2E_DB=$T/unit_$b.db timeout 600 .venv/bin/python "$f" 2>&1); rc=$?
    if [ "$rc" = 0 ]; then pass_n=$((pass_n+1)); echo "$b: PASS (unit) | $(echo "$out" | tail -1 | cut -c1-90)"
    else fail=1; fail_n=$((fail_n+1)); echo "$b: FAIL (unit) rc=$rc"; echo "$out" | tail -6 | sed 's/^/    | /' | cut -c1-240; fi
  done
fi
.venv/bin/python tests/crawl.py http://127.0.0.1:8811 "$MMIT_PWFILE" 2>&1 | tee "$T/crawl.out" | tail -3
pkill -f "uvicorn app.main:app --port 8811" 2>/dev/null || true
echo "SUMMARY pass=$pass_n fail=$fail_n skip=$skip_n (fail means unexplained/product; skip is env/fixture with reason)"
[ "$OWNED_TMP" = 1 ] && echo "isolated DATA_DIR was $T (left in place for inspection; rm -rf to clean)"
exit $fail
