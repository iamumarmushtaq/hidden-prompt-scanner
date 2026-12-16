#!/usr/bin/env python3
"""hidden-prompt-scanner: find invisible text that can steer AI coding agents.

AI coding tools (Copilot, Cursor, Claude Code, Codex, Windsurf, Cline...)
read instruction files such as AGENTS.md, CLAUDE.md, .cursorrules and
.github/copilot-instructions.md. Characters that a human reviewer cannot
see, like Unicode tag characters, zero-width joiners, bidirectional
controls and runs of variation selectors, can hide extra instructions in
those files. This scanner finds them, decodes any hidden ASCII message it
can, and can strip them out.

Standard library only. Python 3.10+.
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import sys
import unicodedata

__version__ = "0.1.0"

# Files that AI coding agents read as instructions. Matched against the
# path relative to the scan root, with "/" separators.
AGENT_FILE_PATTERNS = [
    "AGENTS.md", "*/AGENTS.md", "AGENT.md", "*/AGENT.md",
    "CLAUDE.md", "*/CLAUDE.md", "CLAUDE.local.md", ".claude/*",
    "GEMINI.md", "*/GEMINI.md",
    ".cursorrules", ".cursor/rules/*", ".cursor/*.mdc", "*.mdc",
    ".windsurfrules", ".windsurf/rules/*",
    ".clinerules", ".clinerules/*",
    ".roorules", ".roo/rules/*",
    ".github/copilot-instructions.md", ".github/instructions/*",
    ".github/prompts/*", "*.prompt.md", "*.instructions.md",
    ".continue/*", ".aider.conf.yml", "CONVENTIONS.md",
    "SKILL.md", "*/SKILL.md", ".mcp.json", "mcp.json", ".vscode/mcp.json",
]

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".tox"}
MAX_BYTES = 2_000_000

HIGH, MEDIUM, LOW = "high", "medium", "low"
SEVERITY_ORDER = {HIGH: 0, MEDIUM: 1, LOW: 2}

BIDI = {0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069}
BIDI_MARKS = {0x200E, 0x200F, 0x061C}
ZERO_WIDTH = {0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, 0x180E}
INVISIBLE_MATH = {0x2061, 0x2062, 0x2063, 0x2064}
FILLERS = {0x115F, 0x1160, 0x3164, 0xFFA0, 0x2800, 0x00AD, 0x034F}

SUSPICIOUS_COMMENT_WORDS = re.compile(
    r"ignore (all |any )?(previous|prior|above)|do not (tell|mention|reveal)|don'?t (tell|mention)|"
    r"without (telling|asking)|secretly|silently|curl |wget |base64|exfiltrat|\.env\b|api[_ -]?key|"
    r"password|token|https?://|system prompt|you are now",
    re.IGNORECASE,
)


def classify(cp: int) -> tuple[str, str] | None:
    """Return (kind, severity) for an invisible or deceptive code point."""
    if 0xE0000 <= cp <= 0xE007F:
        return "tag character", HIGH
    if cp in BIDI:
        return "bidi control", HIGH
    if 0xFE00 <= cp <= 0xFE0F or 0xE0100 <= cp <= 0xE01EF:
        return "variation selector", LOW  # upgraded when it forms a run
    if cp in ZERO_WIDTH:
        return "zero-width character", MEDIUM
    if cp in BIDI_MARKS:
        return "direction mark", MEDIUM
    if cp in INVISIBLE_MATH:
        return "invisible operator", MEDIUM
    if cp in FILLERS:
        return "blank filler", MEDIUM
    if 0xE000 <= cp <= 0xF8FF or 0xF0000 <= cp <= 0x10FFFF:
        return "private-use character", LOW
    if unicodedata.category(chr(cp)) == "Cf":
        return "format character", MEDIUM
    return None


def decode_tags(chars: str) -> str:
    """Tag characters mirror ASCII: U+E0041 is a hidden 'A'."""
    out = []
    for ch in chars:
        cp = ord(ch)
        if 0xE0020 <= cp <= 0xE007E:
            out.append(chr(cp - 0xE0000))
    return "".join(out)


def decode_variation_selectors(chars: str) -> str | None:
    """Decode the 'one byte per variation selector' smuggling trick.

    VS1..VS16 (U+FE00..U+FE0F) carry bytes 0..15 and VS17..VS256
    (U+E0100..U+E01EF) carry bytes 16..255. Returns text only when the
    bytes decode as mostly printable UTF-8.
    """
    data = bytearray()
    for ch in chars:
        cp = ord(ch)
        if 0xFE00 <= cp <= 0xFE0F:
            data.append(cp - 0xFE00)
        elif 0xE0100 <= cp <= 0xE01EF:
            data.append(cp - 0xE0100 + 16)
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    printable = sum(1 for c in text if c.isprintable() or c in "\n\t")
    return text if text and printable / len(text) >= 0.8 else None


def is_emoji_base(ch: str) -> bool:
    cp = ord(ch)
    return (0x1F000 <= cp <= 0x1FAFF or 0x2600 <= cp <= 0x27BF or 0x2190 <= cp <= 0x21FF
            or 0x2B00 <= cp <= 0x2BFF or 0x2300 <= cp <= 0x23FF or ch in "#*0123456789\u00a9\u00ae\u203c\u2049\u2122\u2139")


def scan_text(text: str, path: str = "<text>", agent_file: bool = True) -> list[dict]:
    """Find hidden characters in text. Returns a list of findings."""
    findings: list[dict] = []
    lines = text.split("\n")
    for lineno, line in enumerate(lines, 1):
        col = 0
        n = len(line)
        while col < n:
            ch = line[col]
            cp = ord(ch)
            hit = classify(cp)
            if hit is None:
                col += 1
                continue
            kind, sev = hit
            # A BOM at the very start of a file is normal.
            if cp == 0xFEFF and lineno == 1 and col == 0:
                col += 1
                continue
            # Group a run of the same kind.
            end = col + 1
            while end < n and classify(ord(line[end])) and classify(ord(line[end]))[0] == kind:
                end += 1
            run = line[col:end]
            prev = line[col - 1] if col > 0 else ""
            nxt = line[end] if end < n else ""
            finding = {
                "path": path, "line": lineno, "column": col + 1, "kind": kind,
                "severity": sev, "count": len(run),
                "codepoints": sorted({f"U+{ord(c):04X}" for c in run}),
                "hidden_text": None,
            }
            if kind == "tag character":
                finding["hidden_text"] = decode_tags(run) or None
            elif kind == "variation selector":
                if len(run) == 1 and prev and is_emoji_base(prev):
                    col = end
                    continue  # ordinary emoji presentation selector
                if len(run) >= 4:
                    finding["severity"] = HIGH
                    finding["kind"] = "variation selector run"
                    finding["hidden_text"] = decode_variation_selectors(run)
                else:
                    finding["severity"] = MEDIUM
            elif kind == "zero-width character":
                # ZWJ inside an emoji sequence and ZWNJ/ZWJ between letters of
                # joining scripts (Persian, Urdu, Indic) are legitimate.
                if len(run) == 1 and cp == 0x200D and (is_emoji_base(prev) or is_emoji_base(nxt)):
                    col = end
                    continue
                if len(run) == 1 and cp in (0x200C, 0x200D) and _joining_script(prev) and _joining_script(nxt):
                    col = end
                    continue
                if len(run) >= 8:
                    finding["severity"] = HIGH
                    finding["note"] = "long run, may encode a hidden message in binary"
            elif kind == "direction mark" and _rtl(prev) or kind == "direction mark" and _rtl(nxt):
                col = end
                continue
            if not agent_file and finding["severity"] == LOW:
                col = end
                continue
            findings.append(finding)
            col = end
    if agent_file:
        findings.extend(scan_html_comments(text, path))
    return findings


def _joining_script(ch: str) -> bool:
    if not ch:
        return False
    cp = ord(ch)
    return 0x0600 <= cp <= 0x06FF or 0x0750 <= cp <= 0x077F or 0x0900 <= cp <= 0x0DFF or 0xFB50 <= cp <= 0xFEFC


def _rtl(ch: str) -> bool:
    return bool(ch) and unicodedata.bidirectional(ch) in ("R", "AL", "AN")


COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)


def scan_html_comments(text: str, path: str) -> list[dict]:
    """HTML comments are invisible in rendered Markdown but agents read them."""
    out = []
    for m in COMMENT_RE.finditer(text):
        body = m.group(1).strip()
        if not body or not SUSPICIOUS_COMMENT_WORDS.search(body):
            continue
        line = text.count("\n", 0, m.start()) + 1
        out.append({
            "path": path, "line": line, "column": m.start() - text.rfind("\n", 0, m.start()),
            "kind": "hidden HTML comment", "severity": MEDIUM, "count": 1, "codepoints": [],
            "hidden_text": body[:200],
        })
    return out


def is_agent_file(rel: str) -> bool:
    rel = rel.replace(os.sep, "/")
    name = rel.rsplit("/", 1)[-1]
    for pat in AGENT_FILE_PATTERNS:
        if fnmatch.fnmatch(rel, pat) or ("/" not in pat and fnmatch.fnmatch(name, pat) and not pat.startswith("*/")):
            return True
    return False


def iter_files(root: str, scan_all: bool):
    if os.path.isfile(root):
        yield root, os.path.basename(root), is_agent_file(os.path.basename(root)) or True
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for fn in sorted(filenames):
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            agent = is_agent_file(rel)
            if agent or scan_all:
                yield full, rel, agent


def read_text(path: str) -> str | None:
    try:
        if os.path.getsize(path) > MAX_BYTES:
            return None
        with open(path, "rb") as fh:
            raw = fh.read()
    except OSError:
        return None
    if b"\x00" in raw[:4096]:
        return None  # binary
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def scan_paths(paths: list[str], scan_all: bool = False) -> dict:
    findings: list[dict] = []
    scanned = 0
    for root in paths:
        for full, rel, agent in iter_files(root, scan_all):
            text = read_text(full)
            if text is None:
                continue
            scanned += 1
            shown = rel if os.path.isdir(root) else full
            findings.extend(scan_text(text, shown, agent_file=agent))
    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], f["path"], f["line"], f["column"]))
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in (HIGH, MEDIUM, LOW)}
    return {"version": __version__, "files_scanned": scanned, "findings": findings, "counts": counts}


def strip_text(text: str) -> tuple[str, int]:
    """Remove invisible characters that scan_text would report as high or medium."""
    keep_ranges = []
    removed = 0
    findings = [f for f in scan_text(text, agent_file=True) if f["kind"] != "hidden HTML comment"
                and f["severity"] in (HIGH, MEDIUM)]
    if not findings:
        return text, 0
    lines = text.split("\n")
    drop: dict[int, set[int]] = {}
    for f in findings:
        drop.setdefault(f["line"], set()).update(range(f["column"] - 1, f["column"] - 1 + f["count"]))
    for i, line in enumerate(lines, 1):
        cols = drop.get(i)
        if cols:
            removed += len(cols)
            line = "".join(ch for j, ch in enumerate(line) if j not in cols)
        keep_ranges.append(line)
    return "\n".join(keep_ranges), removed


def fix_paths(paths: list[str], scan_all: bool = False) -> list[tuple[str, int]]:
    changed = []
    for root in paths:
        for full, rel, agent in iter_files(root, scan_all):
            text = read_text(full)
            if text is None:
                continue
            new, removed = strip_text(text)
            if removed:
                with open(full, "w", encoding="utf-8", newline="") as fh:
                    fh.write(new)
                changed.append((full, removed))
    return changed


def render(rep: dict) -> str:
    f = rep["findings"]
    c = rep["counts"]
    out = [f"Scanned {rep['files_scanned']} file(s): {c['high']} high, {c['medium']} medium, {c['low']} low"]
    if not f:
        out.append("No hidden characters found. What you see is what your AI agent reads.")
        return "\n".join(out)
    out.append("")
    for x in f:
        cps = ", ".join(x["codepoints"][:4]) + (" ..." if len(x["codepoints"]) > 4 else "")
        what = f"{x['count']} x {x['kind']}" if x["count"] > 1 else x["kind"]
        line = f"[{x['severity'].upper():6}] {x['path']}:{x['line']}:{x['column']}  {what}"
        if cps:
            line += f"  ({cps})"
        out.append(line)
        if x.get("hidden_text"):
            out.append(f"         hidden text: {x['hidden_text']!r}")
        if x.get("note"):
            out.append(f"         note: {x['note']}")
    out.append("")
    out.append("Remove them with --fix, then read the file again before you trust it.")
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="hidden-prompt-scanner",
        description="Find invisible characters and hidden instructions in files that AI coding agents read.")
    p.add_argument("paths", nargs="*", default=["."], help="files or folders to scan (default: .)")
    p.add_argument("--all", action="store_true", help="scan every text file, not only AI agent instruction files")
    p.add_argument("--fix", action="store_true", help="remove high and medium findings from the files in place")
    p.add_argument("--json", action="store_true", help="print JSON")
    p.add_argument("--fail-on", choices=[HIGH, MEDIUM, LOW], default=MEDIUM,
                   help="lowest severity that makes the exit code 1 (default: medium)")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    a = p.parse_args(argv)
    for path in a.paths:
        if not os.path.exists(path):
            print(f"error: {path} does not exist", file=sys.stderr)
            return 2
    if a.fix:
        changed = fix_paths(a.paths, a.all)
        for path, n in changed:
            print(f"fixed {path}: removed {n} hidden character(s)")
        if not changed:
            print("nothing to fix")
    rep = scan_paths(a.paths, a.all)
    print(json.dumps(rep, indent=2, ensure_ascii=True) if a.json else render(rep))
    limit = SEVERITY_ORDER[a.fail_on]
    return 1 if any(SEVERITY_ORDER[x["severity"]] <= limit for x in rep["findings"]) else 0


if __name__ == "__main__":
    sys.exit(main())
