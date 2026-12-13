"""Regression: PAN-OS SWInstall job FIN/FAIL with a 'successfully completed' detail is a finished install (seen live on Panorama)."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("ITOPS_DB", "/tmp/mmit-quirk-test.db")
from app.p4 import panos_upgrade as PU


class Drv:
    def __init__(self, jobs): self.jobs = list(jobs)
    def job(self, j): return self.jobs.pop(0)


def test_install_fail_with_success_detail_is_ok():
    PU.POLL_S = 0
    j = {"status": "FIN", "result": "FAIL", "progress": "", "details": "Software installation of version 11.2.16-h4 successfully completed. Please reboot to switch to the new version."}
    step = {}
    PU._wait_job(Drv([{"status": "ACT", "result": "PEND", "progress": "50", "details": ""}, j]), "475", step)
    assert step["job"] == "475" and PU.install_succeeded(j)


def test_real_failure_still_fails():
    PU.POLL_S = 0
    j = {"status": "FIN", "result": "FAIL", "progress": "", "details": "Failed to install: not enough disk space"}
    try:
        PU._wait_job(Drv([j]), "9", {}); assert False, "should raise"
    except PU.PanError as e:
        assert e.code == "job_failed"
    assert not PU.install_succeeded({"status": "ACT", "details": "Software installation of version 1.2.3 successfully completed"})


if __name__ == "__main__":
    test_install_fail_with_success_detail_is_ok(); test_real_failure_still_fails(); print("ok")
