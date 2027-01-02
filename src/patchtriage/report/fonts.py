"""Typography for the HTML reports.

A report is one file that must look the same on a machine without network
access, so the fonts are embedded in it. Tokens and faces come from the same
stylesheet as the web application.
"""
import base64
import re
from functools import lru_cache
from importlib.resources import files


@lru_cache(maxsize=1)
def font_css() -> str:
    """Return the shared type styles with every font file inlined."""
    web = files("patchtriage") / "webapp"

    def inline(match):
        raw = (web / "fonts" / match[1]).read_bytes()
        return f'url("data:font/woff2;base64,{base64.b64encode(raw).decode("ascii")}")'

    css = (web / "typography.css").read_text(encoding="utf-8")
    return re.sub(r'url\("/fonts/([A-Za-z0-9-]+\.woff2)"\)', inline, css)
