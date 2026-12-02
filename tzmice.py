#!/usr/bin/env python3
"""Shim so you can run: python tzmice.py sweep"""

from tzmice.__main__ import main

if __name__ == "__main__":
    raise SystemExit(main())
