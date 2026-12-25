#!/usr/bin/env python3
"""Stdlib-only static checks for the embedded web UI (static/)."""

from __future__ import annotations

from html.parser import HTMLParser
from pathlib import Path
import re
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
STATIC_DIR = ROOT / "static"
INDEX_HTML = STATIC_DIR / "index.html"
STYLE_CSS = STATIC_DIR / "style.css"
APP_JS = STATIC_DIR / "app.js"

REQUIRED_CSS_MARKERS = (
    ".identity-pill",
    "#383e45",
    "#565b63",
    "min(2400px, 96vw)",
)


class IndexHtmlChecker(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.errors: list[str] = []
        self.asset_refs: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        attr_map: dict[str, str | None] = {}
        line, _ = self.getpos()

        if tag_l == "style":
            self.errors.append(f"static/index.html:{line}: inline <style> tag is forbidden")

        for name, value in attrs:
            name_l = name.lower()
            attr_map[name_l] = value
            if name_l.startswith("on"):
                self.errors.append(
                    f"static/index.html:{line}: inline event handler '{name}' on <{tag_l}> is forbidden"
                )
            elif name_l == "style":
                self.errors.append(
                    f"static/index.html:{line}: inline style attribute on <{tag_l}> is forbidden"
                )

        if tag_l == "script" and not attr_map.get("src"):
            self.errors.append(
                f"static/index.html:{line}: inline <script> without src attribute is forbidden"
            )

        for ref_attr in ("src", "href"):
            raw = attr_map.get(ref_attr)
            if not raw:
                continue
            ref = raw.strip()
            if ref.startswith(("http://", "https://", "//", "#", "data:", "mailto:", "tel:")):
                continue
            clean = ref.split("?", 1)[0].split("#", 1)[0]
            if not clean:
                continue
            if clean.startswith("/static/"):
                self.asset_refs.append(clean.lstrip("/"))
            elif clean.startswith("static/"):
                self.asset_refs.append(clean)
            elif not clean.startswith("/"):
                self.asset_refs.append(f"static/{clean}")


def check_html() -> list[str]:
    if not INDEX_HTML.is_file():
        return ["static/index.html is missing"]

    content = INDEX_HTML.read_text(encoding="utf-8")
    parser = IndexHtmlChecker()
    parser.feed(content)
    parser.close()

    errors = list(parser.errors)
    static_root = STATIC_DIR.resolve()
    for rel in sorted(set(parser.asset_refs)):
        target = (ROOT / rel).resolve()
        if not target.is_relative_to(static_root):
            errors.append(f"static/index.html: referenced asset escapes static/: {rel}")
        elif not target.is_file():
            errors.append(f"static/index.html: referenced asset does not exist: {rel}")
    return errors


def check_css() -> list[str]:
    if not STYLE_CSS.is_file():
        return ["static/style.css is missing"]

    raw_css = STYLE_CSS.read_text(encoding="utf-8")
    css = re.sub(r"/\*.*?\*/", "", raw_css, flags=re.DOTALL)

    errors: list[str] = []
    for marker in REQUIRED_CSS_MARKERS:
        if marker not in css:
            errors.append(f"static/style.css: missing required Breeze Dark marker '{marker}'")

    for match in re.finditer(r"([^{}]+)\{([^{}]*)\}", css):
        selector_block = match.group(1)
        body = match.group(2)
        selectors = [s.strip() for s in selector_block.split(",")]
        if any(s == ".container" for s in selectors):
            if re.search(r"(?<![A-Za-z0-9_-])transform\s*:", body):
                errors.append(
                    "static/style.css: 'transform:' declaration on .container is forbidden"
                )
    return errors


def check_js() -> list[str]:
    if not APP_JS.is_file():
        return ["static/app.js is missing"]

    node = shutil.which("node")
    if node is None:
        return ["node is required to syntax-check static/app.js"]

    proc = subprocess.run(
        [node, "--check", str(APP_JS)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()
        return [f"static/app.js: syntax check failed: {detail}"]
    return []


def main() -> int:
    errors = [*check_html(), *check_css(), *check_js()]
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1
    print("OK: static/index.html, static/style.css, and static/app.js checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
