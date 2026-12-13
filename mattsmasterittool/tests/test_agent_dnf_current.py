"""Agent 2.4.2: dnf check-update pending rows carry the installed ("current") version on Rocky / RHEL / Alma 9 + 10 and Fedora.
Before 2.4.2 the column was always blank on dnf hosts; apt hosts already had it from apt-get -s."""
import importlib.util, pathlib

AGENT = pathlib.Path(__file__).resolve().parents[1] / "agent" / "mmit_agent.py"


def _load():
    spec = importlib.util.spec_from_file_location("mmit_agent_dnfcur", AGENT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


A = _load()

# rpm -qa --qf '%{NAME}\t%{ARCH}\t%{EPOCH}\t%{VERSION}-%{RELEASE}\n' as printed on a Rocky 9 host
RPM_EL9 = (
    "openssl\tx86_64\t1\t3.0.7-27.el9\n"
    "openssl-libs\tx86_64\t1\t3.0.7-27.el9\n"
    "openssl-libs\ti686\t1\t3.0.7-26.el9\n"
    "kernel-core\tx86_64\t(none)\t5.14.0-570.12.1.el9_6\n"
    "tzdata\tnoarch\t(none)\t2025a-1.el9\n"
    "bash\tx86_64\t0\t5.1.8-9.el9\n"
    "garbage line without tabs\n"
)

DNF_EL9 = (
    "\n"
    "Last metadata expiration check: 0:12:01 ago on Sat 12 Dec 2026 10:00:00 AM CST.\n"
    "openssl.x86_64                1:3.0.7-28.el9           baseos\n"
    "openssl-libs.i686             1:3.0.7-28.el9           baseos\n"
    "kernel-core.x86_64            5.14.0-611.5.1.el9_7     baseos\n"
    "tzdata.noarch                 2025b-1.el9              baseos\n"
    "bash.x86_64                   5.1.8-10.el9             baseos\n"
    "python3.12-libs.x86_64        3.12.9-1.el9             appstream\n"
    "Obsoleting Packages\n"
)

# Rocky 10: same format, el10 releases, an aarch64 host
RPM_EL10 = "glibc\taarch64\t(none)\t2.39-37.el10\nsystemd\taarch64\t(none)\t257-9.el10\n"
DNF_EL10 = "glibc.aarch64   2.39-43.el10_1   baseos\nsystemd.aarch64   257-13.el10   baseos\nnew-dep.noarch   1.0-1.el10   appstream\n"


def test_rpm_map_epoch_and_arch():
    m = A.parse_rpm_installed(RPM_EL9)
    assert m[("openssl", "x86_64")] == "1:3.0.7-27.el9"          # epoch kept in dnf's own format
    assert m[("kernel-core", "x86_64")] == "5.14.0-570.12.1.el9_6"  # (none) epoch dropped
    assert m[("bash", "x86_64")] == "5.1.8-9.el9"                   # epoch 0 dropped like dnf prints it
    assert m["openssl-libs"] == "1:3.0.7-27.el9"                    # bare name = first arch seen
    assert m[("openssl-libs", "i686")] == "1:3.0.7-26.el9"
    assert not any("garbage" in str(k) for k in m)


def test_rocky9_current_column_filled():
    rows = A.parse_dnf_check(DNF_EL9, {"openssl"}, A.parse_rpm_installed(RPM_EL9))
    by = {r["name"]: r for r in rows}
    assert list(by) == ["openssl", "openssl-libs", "kernel-core", "tzdata", "bash", "python3.12-libs"]
    assert by["openssl"] == {"name": "openssl", "current": "1:3.0.7-27.el9", "available": "1:3.0.7-28.el9", "security": True, "source": "baseos"}
    assert by["openssl-libs"]["current"] == "1:3.0.7-26.el9"        # exact name.arch match beats the bare name (multilib)
    assert by["kernel-core"]["current"] == "5.14.0-570.12.1.el9_6"
    assert by["tzdata"]["current"] == "2025a-1.el9"                   # .noarch suffix stripped
    assert by["bash"]["current"] == "5.1.8-9.el9"
    assert by["python3.12-libs"]["current"] == ""                    # dotted name, not installed yet -> blank, not a crash
    assert not any(r["name"].startswith(("Last", "Obsoleting")) for r in rows)


def test_rocky10_current_column_and_not_installed():
    rows = A.parse_dnf_check(DNF_EL10, set(), A.parse_rpm_installed(RPM_EL10))
    assert [(r["name"], r["current"], r["available"]) for r in rows] == [
        ("glibc", "2.39-37.el10", "2.39-43.el10_1"), ("systemd", "257-9.el10", "257-13.el10"), ("new-dep", "", "1.0-1.el10")]


def test_without_installed_map_is_backward_compatible():
    rows = A.parse_dnf_check(DNF_EL9, {"openssl"})
    assert all(r["current"] == "" for r in rows) and rows[0]["name"] == "openssl" and rows[0]["security"]


def test_pending_updates_uses_rpm_map(monkeypatch):
    calls = []

    def fake_run(cmd, timeout=300):
        calls.append(cmd[0])
        if cmd[:2] == ["dnf", "-q"] and "check-update" in cmd: return 100, DNF_EL10, ""
        if cmd[0] == "rpm": return 0, RPM_EL10, ""
        return 0, "", ""

    monkeypatch.setattr(A, "_has", lambda c: c in ("dnf", "rpm"))
    monkeypatch.setattr(A, "_run", fake_run)
    pend, raw = A.pending_updates()
    assert "rpm" in calls and pend[0]["current"] == "2.39-37.el10" and "glibc.aarch64" in raw
    assert A.VERSION == "2.4.2"
