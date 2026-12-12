"""Version shown in the UI and API. BUILD_DATE and GIT_SHA are stamped at image build time."""
import os

VERSION = "1.0.2"


def _build_date():
    if os.environ.get("ACR_BUILD_DATE"):
        return os.environ["ACR_BUILD_DATE"]
    import datetime
    import subprocess
    here = os.path.dirname(os.path.abspath(__file__))
    try:
        d = subprocess.run(["git", "-C", here, "log", "-1", "--format=%cs"], capture_output=True, text=True, timeout=5).stdout.strip()
        if d:
            return d
    except Exception:
        pass
    newest = max(os.path.getmtime(os.path.join(r, f)) for r, _, fs in os.walk(here) for f in fs if f.endswith((".py", ".html", ".css")))
    return datetime.date.fromtimestamp(newest).isoformat()


BUILD_DATE = _build_date()
GIT_SHA = os.environ.get("ACR_GIT_SHA", "dev")
# Public download location (network-tools monorepo folder, published later). Overridable.
LATEST_URL = os.environ.get("ACR_LATEST_URL", "https://github.com/firehuge/network-tools/tree/main/auto-certificate-renewal")


def info() -> dict:
    return {"name": "Auto-Certificate-Renewal", "version": VERSION, "build_date": BUILD_DATE,
            "git_sha": GIT_SHA, "latest_url": LATEST_URL}


def asset_v() -> str:
    """Query-string token for /static URLs, so a new build is a new cache key."""
    import re
    ver = re.sub(r"[^0-9A-Za-z._-]", "", VERSION) or "dev"
    sha = re.sub(r"[^0-9A-Za-z._-]", "", str(GIT_SHA or "dev"))[:40] or "dev"
    return f"{ver}-{sha}"


def static_url(name: str) -> str:
    """Versioned /static URL used in templates (filename only)."""
    name = os.path.basename(str(name).replace("\\", "/"))
    return f"/static/{name}?v={asset_v()}"


def static_cache_control(query_v: str | None) -> str:
    """Long-cache when the query matches this build; otherwise revalidate."""
    if query_v and query_v == asset_v():
        return "public, max-age=31536000, immutable"
    return "no-cache, must-revalidate"
