"""Agent os-release parsing works without platform.freedesktop_os_release (Python 3.9 on Rocky / RHEL 9)."""
import importlib.util, pathlib, platform

AGENT = pathlib.Path(__file__).resolve().parents[1] / "agent" / "mmit_agent.py"


def _load():
    spec = importlib.util.spec_from_file_location("mmit_agent_osrel", AGENT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_os_release_fallback_parses_file(tmp_path, monkeypatch):
    a = _load()
    f = tmp_path / "os-release"
    f.write_text('NAME="Rocky Linux"\nVERSION_ID="9.9"\nID="rocky"\n# comment\nPRETTY_NAME="Rocky Linux 9.9 (Blue Onyx)"\n')

    def boom():
        raise AttributeError("no freedesktop_os_release on 3.9")

    monkeypatch.setattr(platform, "freedesktop_os_release", boom, raising=False)
    r = a._os_release(str(f))
    assert r["ID"] == "rocky" and r["VERSION_ID"] == "9.9" and r["PRETTY_NAME"] == "Rocky Linux 9.9 (Blue Onyx)"
