"""Regression: a reboot refused with 'User not authorized' (custom XML-API-only role) surfaces an actionable role hint."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("ITOPS_DB", "/tmp/mmit-reboot-test.db")
from app.p4 import panos_upgrade as PU


class Pan:
    def __init__(self, err): self.err = err
    def op(self, cmd, target=None):
        if self.err: raise self.err
        return "<response status='success'/>"


def test_reboot_denied_gets_hint():
    d = PU.DirectDriver(Pan(PU.PanError("http_403", "User not authorized to perform this operation.")))
    try:
        d.reboot("1.2.3"); assert False, "should raise"
    except PU.PanError as e:
        assert e.code == "http_403" and "User not authorized" in e.msg and "CLI role" in e.msg


def test_other_errors_unchanged_and_success_ok():
    d = PU.DirectDriver(Pan(PU.PanError("x", "timeout")))
    try:
        d.reboot("1.2.3"); assert False
    except PU.PanError as e:
        assert e.msg == "timeout"
    PU.DirectDriver(Pan(None)).reboot("1.2.3")
