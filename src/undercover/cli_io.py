"""Input handling shared by the command-line tools."""

from __future__ import annotations

import argparse
import sys


def read_input(path: str | None, parser: argparse.ArgumentParser) -> str:
    """Read `path` (or stdin for None / "-"), turning I/O errors into a
    normal argparse error (exit code 2) instead of a traceback."""
    if path is None or path == "-":
        return sys.stdin.read()
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError as exc:
        parser.error(f"cannot read {path!r}: {exc.strerror or exc}")


def source_label(path: str | None) -> str:
    return path if path and path != "-" else "<stdin>"
