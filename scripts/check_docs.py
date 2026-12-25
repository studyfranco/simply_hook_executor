#!/usr/bin/env python3
"""Lightweight stdlib-only hygiene checks for docs, links, and SVGs."""

from __future__ import annotations

from pathlib import Path
import re
import sys
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parent.parent
ALLOWED_ROOT_MD = {"README.md", "AGENT.MD"}
LINK_RE = re.compile(r"\[[^\]]*\]\(([^)]+)\)")
SKIP_DIRS = {".git", "target", "node_modules", ".ci-bins"}


def check_root_markdown() -> list[str]:
    errors: list[str] = []
    for entry in sorted(ROOT.iterdir()):
        if entry.is_file() and entry.suffix.lower() == ".md":
            if entry.name not in ALLOWED_ROOT_MD:
                errors.append(
                    f"{entry.name}: root Markdown must only be README.md or AGENT.MD"
                )
    if not (ROOT / "docs" / "INDEX.md").is_file():
        errors.append("docs/INDEX.md is missing")
    return errors


def strip_fenced_code_blocks(text: str) -> str:
    out: list[str] = []
    in_fence = False
    for line in text.splitlines():
        stripped = line.lstrip()
        if stripped.startswith("```") or stripped.startswith("~~~"):
            in_fence = not in_fence
            out.append("")
            continue
        out.append("" if in_fence else line)
    return "\n".join(out)


def check_markdown_links() -> list[str]:
    errors: list[str] = []
    md_files: list[Path] = []
    for name in ALLOWED_ROOT_MD:
        p = ROOT / name
        if p.is_file():
            md_files.append(p)
    docs_dir = ROOT / "docs"
    if docs_dir.is_dir():
        md_files.extend(
            p
            for p in sorted(docs_dir.rglob("*"))
            if p.is_file() and p.suffix.lower() == ".md"
        )

    repo_root = ROOT.resolve()
    for md_path in md_files:
        rel_md = md_path.relative_to(ROOT)
        try:
            content = md_path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            errors.append(f"{rel_md}: failed to read Markdown file: {exc}")
            continue
        text = strip_fenced_code_blocks(content)
        for match in LINK_RE.finditer(text):
            raw = match.group(1).strip()
            if not raw:
                continue
            target = raw.split()[0].strip("<>")
            if target.startswith(
                ("http://", "https://", "mailto:", "tel:", "#", "data:", "file://")
            ):
                continue
            clean = target.split("#", 1)[0].split("?", 1)[0]
            if not clean:
                continue
            resolved = (md_path.parent / clean).resolve()
            if not resolved.is_relative_to(repo_root):
                errors.append(f"{rel_md}: link escapes repository root: {target}")
            elif not resolved.exists():
                errors.append(f"{rel_md}: broken relative link: {target}")
    return errors


def check_svgs() -> list[str]:
    errors: list[str] = []
    for path in sorted(ROOT.rglob("*.svg")):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        rel = path.relative_to(ROOT)
        try:
            root = ET.fromstring(path.read_text(encoding="utf-8"))
        except (ET.ParseError, UnicodeDecodeError, OSError) as exc:
            errors.append(f"{rel}: invalid SVG XML: {exc}")
            continue

        for elem in root.iter():
            tag_local = elem.tag.rsplit("}", 1)[-1].lower()
            if tag_local in {"script", "foreignobject"}:
                errors.append(f"{rel}: <{tag_local}> tag is forbidden in SVG")
            for attr_name, attr_val in elem.attrib.items():
                attr_local = attr_name.rsplit("}", 1)[-1].lower()
                if attr_local.startswith("on"):
                    errors.append(
                        f"{rel}: inline event handler '{attr_name}' is forbidden in SVG"
                    )
                elif attr_local == "href" and attr_val.lstrip().lower().startswith("javascript:"):
                    errors.append(
                        f"{rel}: javascript: URI in '{attr_name}' is forbidden in SVG"
                    )
    return errors


def main() -> int:
    errors = [
        *check_root_markdown(),
        *check_markdown_links(),
        *check_svgs(),
    ]
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1
    print("OK: root Markdown, docs links, and SVG checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
