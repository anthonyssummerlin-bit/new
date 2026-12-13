"""0.35.0-beta.3 public scrub audit: no maintainer last name, customer / agency / org names, lab locations or private
192.168.x.x lab IPs anywhere in the tracked tree (code, templates, installers, docs, README, CHANGELOG, tests).
Also checks the beta version, the public Get-the-latest-version link and that no tracked screenshot is shipped."""
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from public_scrub import scan_repo, find_terms, tracked_files, ROOT

assert find_terms("hello " + "192." + "168.1.1") and not find_terms("192.0.2.10 example.com invitations")
bad = scan_repo(); assert not bad, bad
print("PASS scrub: 0 forbidden words / last name / private lab IPs in", len(tracked_files()), "tracked files")
assert not [f for f in tracked_files() if f.endswith((".png", ".jpg"))  and f.startswith("docs/")], "stale screenshots shipped"
print("PASS no stale docs screenshots tracked")
sys.path.insert(0, str(ROOT))
from app import meta
assert meta.APP_VERSION == "0.35.0-beta.3" == (ROOT / "VERSION").read_text().strip()
assert meta.LATEST_URL == "https://github.com/firehuge/network-tools/tree/main/mattsmasterittool"
print("PASS version 0.35.0-beta.3 + public Get the latest version link")
