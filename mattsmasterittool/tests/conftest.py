"""Plain '.venv/bin/pytest' runs every unit test without PYTHONPATH=. (pythonpath in pyproject.toml).

Most tests/test_*.py files are self-contained scripts (module-level asserts, own temp DATA_DIR/ITOPS_DB set at import).
Importing them all into one pytest process would share the first file's DB and settings, so each script-style file runs
as its own item in a fresh interpreter. Files that define pytest functions (def test_...) are collected normally.
e2e_*.py and tests/*_test.py need a running server and are not collected here (tests/run_all.sh runs them)."""
import os
import pathlib
import re
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
# Files collected in this process (def test_...) share one interpreter: give them a throwaway DATA_DIR / ITOPS_DB before
# anything imports app.db, so a fresh clone (no data/ folder yet) never opens data/itops.db.
import tempfile as _tf
_D = _tf.mkdtemp(prefix="mmit-pytest-")
os.environ.setdefault("DATA_DIR", _D); os.environ.setdefault("ITOPS_DB", os.path.join(_D, "itops.db"))
collect_ignore_glob = ["e2e_*.py", "*_test.py"]


class ScriptItem(pytest.Item):
    def runtest(self):
        env = dict(os.environ)
        for k in ("ITOPS_DB", "DATA_DIR", "E2E_DB"):
            env.pop(k, None)
        env["PYTHONPATH"] = str(ROOT) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
        p = subprocess.run([sys.executable, str(self.path)], cwd=ROOT, env=env, capture_output=True, text=True, timeout=900)
        if p.returncode != 0:
            raise ScriptFailed(p.returncode, (p.stdout[-3000:] + "\n" + p.stderr[-3000:]).strip())

    def repr_failure(self, excinfo):
        if isinstance(excinfo.value, ScriptFailed):
            return f"{self.path.name} exited {excinfo.value.args[0]}\n{excinfo.value.args[1]}"
        return super().repr_failure(excinfo)

    def reportinfo(self):
        return self.path, 0, self.path.name


class ScriptFailed(Exception):
    pass


class ScriptFile(pytest.File):
    def collect(self):
        yield ScriptItem.from_parent(self, name=self.path.stem)


def pytest_pycollect_makemodule(module_path, parent):
    if re.search(r"^def test_", module_path.read_text(errors="replace"), re.M):
        return None
    return ScriptFile.from_parent(parent, path=module_path)
