"""One-time helper: fill in your GitHub username in README, pyproject and docs.

Usage:  python scripts/set_owner.py YOUR_GITHUB_USERNAME
"""

import re
import sys
from pathlib import Path

FILES = ["README.md", "pyproject.toml", "CONTRIBUTING.md"]


def main() -> int:
    if len(sys.argv) != 2 or not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})", sys.argv[1]):
        print("Usage: python scripts/set_owner.py YOUR_GITHUB_USERNAME")
        return 1
    owner = sys.argv[1]
    root = Path(__file__).resolve().parent.parent
    changed = 0
    for name in FILES:
        path = root / name
        text = path.read_text(encoding="utf-8")
        new = text.replace("OWNER", owner)
        if new != text:
            path.write_text(new, encoding="utf-8")
            changed += 1
            print("updated", name)
    print("Done: %d file(s) updated for github.com/%s/agentshield" % (changed, owner))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
