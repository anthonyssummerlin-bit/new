# Updates: click-only check and verified admin install (0.24.0)

**What it proves:** MMIT never updates itself. A global admin clicks **Check for updates**, downloads a release that
passes the signature and SHA-256 checks, ticks the disclaimer and chooses **Install now** or **Schedule later**. The
web app (non-root service account) only writes a request file. A separate root system service copies the package to a
root-only folder, checks it again with root-owned code and the pinned release key, and then runs the safe upgrade script.

## Design

| Piece | Runs as | Job |
|---|---|---|
| About > Check for updates | web app (service account) | One read-only GitHub Releases request per click, private MMIT repo by default; optional token file kept outside git |
| Download and verify | web app | SHA256SUMS must carry a valid Ed25519 signature from the pinned key; the package must match its SHA-256 |
| Install (disclaimer + now/later) | web app | Global admin only; writes `data/updates/install-request.json` (version, hash, time, who) |
| `mmit-update.path` / `mmit-update.timer` | systemd | Starts the helper when the request file changes / every 5 min for scheduled requests; does nothing without a request |
| `data/updates/install-progress.json` | written by root, read by the web app | Stage / percent / message for About's live progress bar (`GET /about/update-status`, global admins only) |
| `/usr/local/sbin/mmit-update-apply` | root | Copies the package to a root-only temp folder, re-verifies it with `/usr/local/lib/mmit-update/verify.py` (root-owned copy of the shared module and the pinned key), then runs `upgrade.sh` (backup, health check, rollback) and writes the result |

## Automated tests (all pass)

| Test | Result |
|---|---|
| `tests/test_update_install.py` | Install is hidden until there is a verified download; no request without the disclaimer; only the verified version can be requested; a package changed on disk after verification is refused (hash mismatch); Schedule later needs a future time and saves the time and hash; a scheduled install can be cancelled; the web service runs as the service account, not root; the root verifier accepts a correctly signed package and rejects a hash mismatch, a signature from an unpinned key and a missing signature |
| `tests/test_updates.py`, `tests/test_toolupdate.py` | Signed download accepted, tampered package refused, offline message (4 + 18 passed) |
| `tests/test_update_status.py` | `/about/update-status` is admin-only JSON; every stage (queued 10, verifying 25, backing_up 45, installing 70, restarting 90, completed 100, failed / rolled back) is reported; stalled, malformed, missing and older-helper state never raises; the real root helper and `upgrade.sh` write progress atomically |
| `tests/e2e_update_progress_browser.py` | headless Chrome drives the bar through every stage, a simulated restart (connection refused, 502/503/504), the 100% finish, failure (amber / red), scheduled countdown + Cancel, the immediate busy bar and double-submit protection; zero page errors |
| `tests/e2e_update_check.py` | The About page makes no request on its own; the click checks once; non-admins can't check or see the button |

## Live checks on the TEST server

| Step | Result |
|---|---|
| Deploy 0.24.0 | The upgrade installed the helper, verifier and pinned key as root-owned files outside the app folder, and enabled the path and timer units |
| Web app user | The MMIT service and its uvicorn processes run as the service account |
| Hand-off drill: the service account wrote a request for a version that was never downloaded | The path unit ran the helper within seconds. Result: **refused, "package missing: download and verify again"**. Nothing was installed. The request and result files were removed afterwards |
| Startup | No update or GitHub requests in the service log after the restart; About shows 0.24.0 and **Get the latest version** |

No signed 0.24.0 release exists yet, so the full download → install path was proven by the unit tests, not live.
