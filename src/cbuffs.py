"""Find common unsafe C string and buffer function calls.

Run ``python buffersc.py path/to/file.c`` or pass a directory to scan its
``.c`` and ``.h`` files recursively. Findings indicate review-worthy patterns,
not proof that an overflow is reachable.
"""

from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence


UNSAFE_FUNCTIONS = {
    "gets": "reads input without a size limit; use fgets with the buffer size",
    "strcpy": "copies without checking the destination size",
    "strcat": "appends without checking the destination size",
    "sprintf": "formats output without checking the destination size; use snprintf",
    "vsprintf": "formats output without checking the destination size; use vsnprintf",
}
CALL_PATTERN = re.compile(
    r"\b(" + "|".join(re.escape(name) for name in UNSAFE_FUNCTIONS) + r")\s*\("
)
C_SOURCE_SUFFIXES = {".c", ".h"}


@dataclass(frozen=True)
class Finding:
    """A potentially unsafe function call and its source location."""

    path: str
    line: int
    function: str
    reason: str


def _mask_comments_and_literals(source: str) -> str:
    """Replace comments and literals with spaces while preserving line breaks."""
    masked = list(source)
    index = 0
    state = "code"

    while index < len(source):
        current = source[index]
        following = source[index + 1] if index + 1 < len(source) else ""

        if state == "code":
            if current == "/" and following == "/":
                masked[index] = masked[index + 1] = " "
                index += 2
                state = "line_comment"
                continue
            if current == "/" and following == "*":
                masked[index] = masked[index + 1] = " "
                index += 2
                state = "block_comment"
                continue
            if current == '"':
                masked[index] = " "
                state = "string"
            elif current == "'":
                masked[index] = " "
                state = "character"
        elif state in {"line_comment", "block_comment", "string", "character"}:
            if current != "\n":
                masked[index] = " "

            if state == "line_comment" and current == "\n":
                state = "code"
            elif state == "block_comment" and current == "*" and following == "/":
                masked[index + 1] = " "
                index += 1
                state = "code"
            elif state in {"string", "character"}:
                if current == "\\":
                    if index + 1 < len(source) and source[index + 1] != "\n":
                        masked[index + 1] = " "
                        index += 1
                elif (state == "string" and current == '"') or (
                    state == "character" and current == "'"
                ):
                    state = "code"

        index += 1

    return "".join(masked)


def scan_source(source: str, path: str = "<input>") -> list[Finding]:
    """Return potential buffer-risk findings from one C source string."""
    code = _mask_comments_and_literals(source)
    findings = []

    for match in CALL_PATTERN.finditer(code):
        findings.append(
            Finding(
                path=path,
                line=source.count("\n", 0, match.start()) + 1,
                function=match.group(1),
                reason=UNSAFE_FUNCTIONS[match.group(1)],
            )
        )

    return findings


def _source_files(paths: Sequence[Path]) -> tuple[list[Path], list[Path]]:
    """Expand directories into C source/header files and report missing paths."""
    files = []
    missing = []

    for path in paths:
        if not path.exists():
            missing.append(path)
        elif path.is_dir():
            files.extend(
                child
                for child in sorted(path.rglob("*"))
                if child.is_file() and child.suffix.lower() in C_SOURCE_SUFFIXES
            )
        elif path.is_file():
            files.append(path)
        else:
            missing.append(path)

    return files, missing


def _parse_arguments(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Report common C functions that can write past a buffer's bounds. "
            "Findings require manual review."
        )
    )
    parser.add_argument(
        "paths",
        nargs="+",
        type=Path,
        help="C source/header files or directories to scan",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    """Run the command-line scanner and return a process status."""
    arguments = _parse_arguments(argv)
    files, missing = _source_files(arguments.paths)

    for path in missing:
        print(
            f"error: path does not exist or is not a regular file: {path}",
            file=sys.stderr,
        )

    if not files and not missing:
        print(
            "error: no .c or .h files found in the supplied directories",
            file=sys.stderr,
        )
        return 2

    findings = []
    for path in files:
        try:
            source = path.read_text(encoding="utf-8")
        except (OSError, UnicodeError) as error:
            print(f"error: cannot read {path}: {error}", file=sys.stderr)
            missing.append(path)
            continue
        findings.extend(scan_source(source, str(path)))

    for finding in findings:
        print(
            f"{finding.path}:{finding.line}: "
            f"{finding.function}(): {finding.reason}"
        )

    if missing:
        return 2
    if findings:
        print(
            f"\nFound {len(findings)} potential issue(s). "
            "Review each call in context."
        )
        return 1

    print(f"No risky calls found in {len(files)} file(s).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())