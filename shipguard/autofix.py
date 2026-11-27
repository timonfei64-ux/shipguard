"""Safe, non-destructive auto-fixes for common launch & hygiene gaps."""

from __future__ import annotations

from datetime import date
from pathlib import Path

BASE_GITIGNORE = """# Secrets & environment
.env
.env.*
!.env.example
*.pem
*.key

# Python
__pycache__/
*.py[cod]
.venv/
venv/
.pytest_cache/
dist/
build/
*.egg-info/

# Node / Web
node_modules/
.next/
.nuxt/
coverage/

# OS & Editors
.DS_Store
Thumbs.db
.vscode/
.idea/
"""


def _mit_license(owner: str = "Project Contributors") -> str:
    year = date.today().year
    return f"""MIT License

Copyright (c) {year} {owner}

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
"""


def apply_safe_fixes(target: str | Path, owner: str = "Project Contributors") -> list[str]:
    """Create missing .gitignore, .env.example, and LICENSE without overwriting existing secrets."""
    root = Path(target).resolve()
    if not root.is_dir():
        raise ValueError(f"Not a directory: {target}")

    actions: list[str] = []

    # 1. Create or patch .gitignore to ensure .env is ignored
    gi = root / ".gitignore"
    if not gi.exists():
        gi.write_text(BASE_GITIGNORE, encoding="utf-8")
        actions.append("Created .gitignore with secret, Python, Node, and OS rules.")
    elif (root / ".env").is_file():
        existing = gi.read_text(encoding="utf-8", errors="ignore")
        lines = {line.strip() for line in existing.splitlines()}
        if not ({".env", ".env*", "*.env"} & lines):
            suffix = "" if existing.endswith("\n") or not existing else "\n"
            gi.write_text(existing + suffix + "\n# Added by ShipGuard\n.env\n.env.*\n!.env.example\n", encoding="utf-8")
            actions.append("Appended .env ignore rules to existing .gitignore.")

    # 2. Safely derive .env.example from .env keys without copying values
    env_file = root / ".env"
    env_example = root / ".env.example"
    if env_file.is_file() and not env_example.exists():
        keys: list[str] = []
        for raw in env_file.read_text(encoding="utf-8", errors="ignore").splitlines():
            stripped = raw.strip()
            if not stripped or stripped.startswith("#"):
                keys.append(raw)
                continue
            if "=" in stripped:
                key = stripped.split("=", 1)[0].strip()
                keys.append(f"{key}=")
        env_example.write_text("\n".join(keys) + "\n", encoding="utf-8")
        actions.append("Generated .env.example from .env keys (values stripped).")

    # 3. Create MIT LICENSE if none exists
    has_license = any((root / name).is_file() for name in ("LICENSE", "LICENSE.md", "LICENSE.txt", "COPYING"))
    if not has_license:
        (root / "LICENSE").write_text(_mit_license(owner), encoding="utf-8")
        actions.append("Created MIT LICENSE file.")

    return actions
