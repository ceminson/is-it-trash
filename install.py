#!/usr/bin/env python3
"""Zero-pip launcher for is-it-trash."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from is_it_trash.cli import main

if __name__ == "__main__":
    args = sys.argv[1:] or ["demo"]
    raise SystemExit(main(args))
