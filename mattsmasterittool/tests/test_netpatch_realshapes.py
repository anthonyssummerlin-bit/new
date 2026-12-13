"""RS-152 regression cases from read-only pre-flight against real lab devices (synthetic, scrubbed values only).

Real response shapes that the fake servers did not cover:
* FortiOS 7.4: HA mode a-p configured but only one member up -> ha-peer lists 1 unit and ha-checksums returns its own row only.
  That is not "out of sync" (nothing to compare) and must not block; it is a single-unit upgrade with a warning.
* PAN-OS: errors such as a superreader admin running request system software check come back as HTTP 403 with an XML body
  (<response status='error' code='403'><result><msg>User not authorized ...</msg></result></response>); MMIT must surface the
  device's message, not a generic httpx "Client error".
* Unlicensed PA-VM: show system info reports <serial>unknown</serial>; the CLI must not register "unknown" as a serial to mask.
* panos-solo pointed at a Panorama (model Panorama / M-series / family pc|m) must be treated as Panorama by the CLI.
"""
import importlib.util, os, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from app.p4 import fortigate_upgrade as FU  # noqa: E402
from app.p4 import panos_upgrade as PU  # noqa: E402


def _cli():
    spec = importlib.util.spec_from_file_location("nplv", os.path.join(ROOT, "scripts", "netpatch_live_verify.py"))
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m


def test_fortigate_single_member_ha_is_not_out_of_sync():
    cfg = {"results": {"mode": "a-p", "group-name": "LAB", "uninterruptible-upgrade": "enable"}}
    peers = {"results": [{"serial_no": "FGT61ETK00000001", "hostname": "fw-a", "primary": True}]}
    sums = {"results": [{"serial_no": "FGT61ETK00000001", "checksum": {"global": "aa", "root": "bb", "all": "cc"}}]}
    ha = FU.ha_summary(cfg, peers, sums)
    assert ha["mode"] == "a-p" and ha["members"] == 1 and ha["in_sync"] is True and ha.get("single_member") is True
    assert "only 1 member" in ha["detail"] and "OUT OF SYNC" not in ha["detail"]


def test_fortigate_two_members_with_different_checksums_still_blocks():
    cfg = {"results": {"mode": "a-p"}}
    peers = {"results": [{"serial_no": "FGT61ETK00000001", "hostname": "fw-a"}, {"serial_no": "FGT61ETK00000002", "hostname": "fw-b"}]}
    sums = {"results": [{"serial_no": "FGT61ETK00000001", "checksum": {"all": "aa"}}, {"serial_no": "FGT61ETK00000002", "checksum": {"all": "bb"}}]}
    ha = FU.ha_summary(cfg, peers, sums)
    assert ha["in_sync"] is False and "OUT OF SYNC" in ha["detail"] and not ha.get("single_member")


def test_fortigate_single_member_live_checks_pass_with_warning():
    class Dev:
        def status(self): return {"status": "success", "serial": "FGT61ETK00000001", "version": "v7.4.9", "build": 2829,
                                  "results": {"model": "FGT61E", "model_name": "FortiGate", "model_number": "61E", "hostname": "fw-a"}}
        def firmware(self): return {"status": "success", "results": {"current": {"version": "v7.4.9"}, "available": []}}
        def ha_config(self): return {"results": {"mode": "a-p"}}
        def ha_peers(self): return {"results": [{"serial_no": "FGT61ETK00000001", "hostname": "fw-a"}]}
        def ha_checksums(self): return {"results": [{"serial_no": "FGT61ETK00000001", "checksum": {"all": "aa"}}]}
        def resources(self): return {"results": {"cpu": [{"current": 0}], "mem": [{"current": 41}]}}
        def backup(self): return b"#config-version=SYNTHETIC\n"
    res, _path = FU.live_checks(Dev(), "7.4.10", source="upload")
    by = {c["name"]: c for c in res["checks"]}
    assert by["HA peer / sync status"]["ok"] is True
    assert by["HA peer present"]["ok"] is False and by["HA peer present"]["blocking"] is False


class _Resp:
    def __init__(self, code, text): self.status_code, self.text = code, text
    def raise_for_status(self):
        if self.status_code >= 400: raise RuntimeError(f"Client error '{self.status_code}'")


def test_panos_http_403_xml_error_surfaces_device_message(monkeypatch):
    import httpx
    body = "<response status = 'error' code = '403'><result><msg>User not authorized to perform this operation.</msg></result></response>"
    monkeypatch.setattr(httpx, "post", lambda *a, **k: _Resp(403, body))
    monkeypatch.setattr(PU, "TRANSPORT", None, raising=False)
    pan = PU.Pan({"host": "198.51.100.30", "key": "k-synthetic", "verify": False, "label": "fw"})
    try:
        pan.op(PU.C_SWCHECK); raise AssertionError("expected PanError")
    except PU.PanError as e:
        assert e.code == "api_error" and "User not authorized" in e.msg


def test_panos_http_403_non_xml_still_unreachable(monkeypatch):
    import httpx
    monkeypatch.setattr(httpx, "post", lambda *a, **k: _Resp(403, "<html>blocked</html>"))
    monkeypatch.setattr(PU, "TRANSPORT", None, raising=False)
    pan = PU.Pan({"host": "198.51.100.30", "key": "k-synthetic", "verify": False, "label": "fw"})
    try:
        pan.op(PU.C_INFO); raise AssertionError("expected PanError")
    except PU.PanError as e:
        assert e.code == "unreachable"


def test_cli_does_not_mask_placeholder_serials():
    m = _cli(); r = m.Redactor() if hasattr(m, "Redactor") else type(m.R)()
    r.mask("unknown"); r.mask("PA-VM-SERIAL-0001")
    out = r("serial unknown, sync unknown; PA-VM-SERIAL-0001")
    assert "unknown, sync unknown" in out and "PA-VM-SERIAL-0001" not in out


def test_cli_detects_panorama_from_system_info():
    m = _cli()
    assert m.is_panorama({"model": "Panorama", "family": "pc"})
    assert m.is_panorama({"model": "M-600", "family": "m"})
    assert not m.is_panorama({"model": "PA-VM", "family": "vm"})
    assert not m.is_panorama({"model": "PA-440", "family": "400"})
    assert not m.is_panorama(None)
