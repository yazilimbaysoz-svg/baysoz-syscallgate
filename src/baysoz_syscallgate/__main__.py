"""Module entry point for ``python -m baysoz_syscallgate``.

Baysöz Labs <baysozlabs@proton.me>
https://github.com/yazilimbaysoz-svg/baysoz-syscallgate
"""

from __future__ import annotations

from baysoz_syscallgate.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
