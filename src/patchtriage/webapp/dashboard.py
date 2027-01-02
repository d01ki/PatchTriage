"""Local console: one shell and design system around the shared asset workspace.

The page is assembled from package files so nothing is loaded from a CDN.
Public deployments use INDEX_HTML from ``page.py`` instead.
"""
from importlib.metadata import PackageNotFoundError, version
from importlib.resources import files

from .page import INDEX_HTML

ROUTES = ("/", "/monitor", "/intelligence", "/assets", "/triage", "/vulnerability", "/evidence",
          "/activity", "/settings")

try:
    _VERSION = version("patchtriage")
except PackageNotFoundError:
    _VERSION = "development"

_SCRIPTS = ("icons.js", "ui.js", "overview.js", "pages.js", "evidence.js", "console.js")


def _read(name):
    return (files(__package__) / name).read_text(encoding="utf-8")


_STYLE = "<style>" + _read("dashboard.css") + "</style>"
_FOOT = f"""<div class="app-status">
<div id="health">Checking collectors</div>
<small>v{_VERSION} · Local workspace</small>
</div>"""
_VIEWS = ('<section id="monitor" lang="en" hidden><div id="monitor-status" role="status"></div>'
          "<main></main></section>\n<script>\n(()=>{\n"
          + "\n".join(_read(name) for name in _SCRIPTS) + "\n})()\n</script>")

# Keep the workspace mounted so navigation preserves selection, in-flight jobs
# and form state.
PAGE = (INDEX_HTML
        .replace("</head>", _STYLE + "</head>", 1)
        .replace('<div class="topactions">', '<nav aria-label="Main"></nav><div class="topactions" hidden>', 1)
        .replace("</header>", _FOOT + "</header>", 1)
        .replace("</body>", _VIEWS + "</body>", 1))
