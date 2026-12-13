"""Backward-compatible entry point: `python scanner.py -u https://example.com`."""

from websentinel.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
