"""Core repository scanner, scoring engine, and output formatters."""

from __future__ import annotations

import fnmatch
from pathlib import Path, PurePosixPath
import time
from typing import Iterable

from .models import Category, Finding, ScanReport, Severity
from .rules import LINE_RULES, SAFE_SECRET_MARKERS, mask_secret

DEFAULT_SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "dist",
    "build",
    ".next",
    ".nuxt",
    "target",
    "coverage",
    ".idea",
}

BINARY_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".svgz",
    ".pdf", ".zip", ".tar", ".gz", ".7z", ".rar",
    ".exe", ".dll", ".so", ".dylib", ".bin", ".wasm",
    ".mp3", ".mp4", ".mov", ".wav", ".woff", ".woff2", ".ttf", ".eot",
    ".pyc", ".pyo", ".db", ".sqlite", ".sqlite3",
}

MAX_FILE_BYTES = 1_000_000  # 1 MB per text file
LARGE_FILE_WARN_BYTES = 5 * 1024 * 1024  # 5 MB artifact warning


def _parse_ignore_lines(text: str) -> list[str]:
    patterns: list[str] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("!"):
            continue
        patterns.append(line.rstrip("/"))
    return patterns


def _is_ignored(rel_posix: str, name: str, patterns: Iterable[str]) -> bool:
    for pat in patterns:
        if fnmatch.fnmatch(name, pat) or fnmatch.fnmatch(rel_posix, pat) or rel_posix.startswith(pat + "/"):
            return True
    return False


def _is_test_file(rel_posix: str) -> bool:
    lower = rel_posix.lower()
    parts = lower.split("/")
    filename = parts[-1]
    return (
        "tests" in parts
        or "test" in parts
        or "__tests__" in parts
        or filename.startswith("test_")
        or ".test." in filename
        or ".spec." in filename
    )


def _compute_grade(score: int) -> str:
    if score >= 95:
        return "A+"
    if score >= 88:
        return "A"
    if score >= 78:
        return "B"
    if score >= 65:
        return "C"
    if score >= 50:
        return "D"
    return "F"


def _check_launch_readiness(
    root_texts: dict[str, str],
    all_paths: set[str],
    has_web_entry: bool,
) -> tuple[list[Finding], list[dict]]:
    """Evaluate repository launch readiness from normalized POSIX root-relative paths."""
    findings: list[Finding] = []
    checks: list[dict] = []

    def record(name: str, passed: bool, detail: str) -> None:
        checks.append({"name": name, "passed": passed, "detail": detail})

    # 1. README.md
    readme_name = next((c for c in ("README.md", "readme.md", "README.rst") if c in all_paths), None)
    if not readme_name:
        record("README.md", False, "Missing README.md")
        findings.append(
            Finding(
                rule_id="LAUNCH-001",
                title="Missing README.md",
                severity=Severity.HIGH,
                category=Category.LAUNCH,
                message="Repositories without a README rarely get stars or adopters.",
                file="README.md",
                fix_hint="Add a concise README with a 1-line pitch, GIF/screenshot, and 1-command install.",
            )
        )
    else:
        content = root_texts.get(readme_name, "")
        lower = content.lower()
        has_install = any(
            k in lower
            for k in ("install", "quickstart", "getting started", "usage", "pip ", "npm ", "npx ", "uvx ", "python ")
        )
        has_visual = any(k in lower for k in ("![", "<img", ".gif", ".png", ".svg", "```"))
        if len(content.strip()) < 180 or not has_install:
            record("README.md", False, "README is too brief or lacks install/usage instructions")
            findings.append(
                Finding(
                    rule_id="LAUNCH-002",
                    title="Weak README Onboarding",
                    severity=Severity.MEDIUM,
                    category=Category.LAUNCH,
                    message="README is very short or lacks clear Quickstart/Installation commands.",
                    file=readme_name,
                    fix_hint="Add a copy-pasteable Quickstart section and a visual demo/code snippet at the top.",
                )
            )
        elif not has_visual:
            record("README.md", True, "Present (tip: add screenshot/GIF for higher conversion)")
            findings.append(
                Finding(
                    rule_id="LAUNCH-003",
                    title="README Has No Visual Demo or Code Block",
                    severity=Severity.INFO,
                    category=Category.LAUNCH,
                    message="Adding a screenshot, GIF, or terminal snippet near the top significantly boosts GitHub stars.",
                    file=readme_name,
                    fix_hint="Add a 15-second terminal GIF, screenshot, or fenced example right below the title.",
                )
            )
        else:
            record("README.md", True, "Strong README with usage & visuals")

    # 2. LICENSE
    has_license = any(name in all_paths for name in ("LICENSE", "LICENSE.md", "LICENSE.txt", "COPYING"))
    record("LICENSE", has_license, "Open-source license present" if has_license else "Missing LICENSE file")
    if not has_license:
        findings.append(
            Finding(
                rule_id="LAUNCH-004",
                title="Missing Open-Source LICENSE",
                severity=Severity.MEDIUM,
                category=Category.LAUNCH,
                message="Without a LICENSE, organizations and many developers cannot legally use your code.",
                file="LICENSE",
                fix_hint="Run `shipguard fix` or add an MIT/Apache-2.0 LICENSE file.",
                auto_fixable=True,
            )
        )

    # 3. .gitignore
    has_gitignore = ".gitignore" in all_paths
    record(".gitignore", has_gitignore, "Present" if has_gitignore else "Missing .gitignore")
    if not has_gitignore:
        findings.append(
            Finding(
                rule_id="HYG-001",
                title="Missing .gitignore",
                severity=Severity.HIGH,
                category=Category.HYGIENE,
                message="Without .gitignore, .env files, caches, or node_modules can be committed accidentally.",
                file=".gitignore",
                fix_hint="Run `shipguard fix` to generate a stack-aware .gitignore.",
                auto_fixable=True,
            )
        )

    # 4. .env vs .env.example & gitignore protection
    has_env = ".env" in all_paths
    has_env_example = any(n in all_paths for n in (".env.example", ".env.sample", ".env.template"))
    if has_env:
        gi_text = root_texts.get(".gitignore", "")
        env_ignored = any(line.strip() in (".env", ".env*", "*.env") for line in gi_text.splitlines())
        if not env_ignored:
            record(".env protection", False, ".env exists and is NOT listed in .gitignore!")
            findings.append(
                Finding(
                    rule_id="SEC-005",
                    title=".env File Not Ignored by Git",
                    severity=Severity.CRITICAL,
                    category=Category.SECRETS,
                    message="A .env file exists in the root directory and is not excluded in .gitignore.",
                    file=".env",
                    fix_hint="Add `.env` to .gitignore immediately before running git add/commit.",
                    auto_fixable=True,
                )
            )
        else:
            record(".env protection", True, ".env is properly gitignored")

        if not has_env_example:
            record(".env.example", False, "Missing .env.example for contributors")
            findings.append(
                Finding(
                    rule_id="LAUNCH-005",
                    title="Missing .env.example Template",
                    severity=Severity.LOW,
                    category=Category.LAUNCH,
                    message="Contributors cannot tell which environment variables are required to run the app.",
                    file=".env.example",
                    fix_hint="Run `shipguard fix` to safely generate .env.example with empty values.",
                    auto_fixable=True,
                )
            )
        else:
            record(".env.example", True, "Present")

    # 5. HTML OpenGraph / Meta check for web apps
    html_candidate = next((c for c in ("index.html", "public/index.html", "src/index.html") if c in all_paths), None)
    if html_candidate and has_web_entry:
        html_text = root_texts.get(html_candidate, "")
        missing_meta = []
        if "<title" not in html_text.lower():
            missing_meta.append("<title>")
        if 'name="description"' not in html_text.lower() and "name='description'" not in html_text.lower():
            missing_meta.append("meta description")
        if "og:title" not in html_text.lower() and "og:image" not in html_text.lower():
            missing_meta.append("OpenGraph (og:title / og:image)")
        if missing_meta:
            record("Web SEO / Social Meta", False, f"Missing: {', '.join(missing_meta)}")
            findings.append(
                Finding(
                    rule_id="LAUNCH-006",
                    title="Missing SEO / Social Share Meta Tags",
                    severity=Severity.LOW,
                    category=Category.LAUNCH,
                    message=f"{html_candidate} is missing {', '.join(missing_meta)} for rich link previews.",
                    file=html_candidate,
                    fix_hint='Add <title>, <meta name="description">, and OpenGraph tags for clean X/Discord/HN previews.',
                )
            )
        else:
            record("Web SEO / Social Meta", True, "Meta & OpenGraph tags found")

    # 6. Dependency lock / manifest check
    if any(n in all_paths for n in ("package.json", "pyproject.toml", "requirements.txt", "Cargo.toml", "go.mod")):
        record("Project Manifest", True, "Dependency manifest present")

    return findings, checks


def _build_report(
    target_label: str,
    text_files: list[tuple[str, str]],
    large_files: list[tuple[str, int]],
    all_paths: set[str],
    root_texts: dict[str, str],
    has_web_entry: bool,
    start: float,
) -> ScanReport:
    """Run line rules, launch readiness checks, and scoring over collected files."""
    findings: list[Finding] = []
    files_scanned = 0
    lines_scanned = 0
    todo_count = 0

    for rel_posix, size in large_files:
        findings.append(
            Finding(
                rule_id="HYG-002",
                title="Large File in Repository",
                severity=Severity.MEDIUM,
                category=Category.HYGIENE,
                message=f"File is {size / (1024 * 1024):.1f} MB — large assets bloat git clones.",
                file=rel_posix,
                fix_hint="Move large binaries to GitHub Releases, Git LFS, or external object storage.",
            )
        )

    for rel_posix, text in sorted(text_files, key=lambda item: item[0]):
        ext = PurePosixPath(rel_posix).suffix.lower()
        files_scanned += 1
        lines = text.splitlines()
        lines_scanned += len(lines)
        is_test = _is_test_file(rel_posix)

        # Skip ShipGuard's own rule definitions when self-scanning so regex strings aren't flagged as bugs
        if rel_posix.endswith("shipguard/rules.py"):
            continue

        for line_no, line in enumerate(lines, start=1):
            if len(line) > 2000:
                continue
            for rule in LINE_RULES:
                if rule.file_extensions and ext not in rule.file_extensions:
                    continue
                if rule.exclude_extensions and ext in rule.exclude_extensions:
                    continue
                if rule.ignore_test_files and is_test:
                    continue
                if rule.rule_id == "SLOP-002" and todo_count >= 12:
                    continue

                match = rule.pattern.search(line)
                if not match:
                    continue

                matched_text = match.group(0)
                if rule.category == Category.SECRETS:
                    lower_line = line.lower()
                    if any(marker in lower_line for marker in SAFE_SECRET_MARKERS):
                        continue

                if rule.rule_id == "SLOP-002":
                    todo_count += 1

                snippet = line.strip()
                if rule.redact_match:
                    snippet = snippet.replace(matched_text, mask_secret(matched_text))
                if len(snippet) > 140:
                    snippet = snippet[:137] + "..."

                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        title=rule.title,
                        severity=rule.severity,
                        category=rule.category,
                        message=rule.message,
                        file=rel_posix,
                        line=line_no,
                        snippet=snippet,
                        fix_hint=rule.fix_hint,
                    )
                )

    launch_findings, readiness_checks = _check_launch_readiness(root_texts, all_paths, has_web_entry)
    findings.extend(launch_findings)

    findings.sort(key=lambda f: (f.severity.rank, f.file, f.line, f.rule_id))

    penalty = 0
    seen_rule_penalties: dict[str, int] = {}
    for f in findings:
        current = seen_rule_penalties.get(f.rule_id, 0)
        cap = f.severity.weight * 2
        if current < cap:
            add = min(f.severity.weight, cap - current)
            penalty += add
            seen_rule_penalties[f.rule_id] = current + add

    score = max(0, min(100, 100 - penalty))
    grade = _compute_grade(score)

    sev_counts = {s.value: 0 for s in Severity}
    cat_counts = {c.value: 0 for c in Category}
    for f in findings:
        sev_counts[f.severity.value] += 1
        cat_counts[f.category.value] += 1

    duration_ms = int((time.perf_counter() - start) * 1000)
    return ScanReport(
        target_path=target_label,
        score=score,
        grade=grade,
        files_scanned=files_scanned,
        lines_scanned=lines_scanned,
        duration_ms=duration_ms,
        findings=findings,
        summary_by_severity=sev_counts,
        summary_by_category=cat_counts,
        readiness_checks=readiness_checks,
    )


def scan_directory(target: str | Path) -> ScanReport:
    """Scan a target directory on disk and return a complete ScanReport."""
    start = time.perf_counter()
    root = Path(target).resolve()
    if not root.exists() or not root.is_dir():
        raise ValueError(f"Target path is not an existing directory: {target}")

    ignore_patterns: list[str] = []
    for fname in (".gitignore", ".shipguardignore"):
        fp = root / fname
        if fp.is_file():
            try:
                ignore_patterns.extend(_parse_ignore_lines(fp.read_text(encoding="utf-8", errors="ignore")))
            except OSError:
                pass

    text_files: list[tuple[str, str]] = []
    large_files: list[tuple[str, int]] = []
    all_paths: set[str] = set()
    root_texts: dict[str, str] = {}
    has_web_entry = False

    readiness_text_names = {
        "README.md", "readme.md", "README.rst", ".gitignore",
        "index.html", "public/index.html", "src/index.html",
    }

    for path in sorted(root.rglob("*")):
        if path.is_dir():
            continue

        rel = path.relative_to(root)
        parts = rel.parts
        if any(p in DEFAULT_SKIP_DIRS for p in parts[:-1]):
            continue

        rel_posix = rel.as_posix()
        if path.name != ".env" and _is_ignored(rel_posix, path.name, ignore_patterns):
            continue

        all_paths.add(rel_posix)
        ext = path.suffix.lower()
        if ext in (".html", ".htm"):
            has_web_entry = True

        try:
            size = path.stat().st_size
        except OSError:
            continue

        if size >= LARGE_FILE_WARN_BYTES:
            large_files.append((rel_posix, size))
            continue

        if ext in BINARY_EXTENSIONS or size > MAX_FILE_BYTES:
            continue

        try:
            text = path.read_text(encoding="utf-8", errors="strict")
        except (UnicodeDecodeError, OSError):
            continue

        text_files.append((rel_posix, text))
        if rel_posix in readiness_text_names:
            root_texts[rel_posix] = text

    return _build_report(str(root), text_files, large_files, all_paths, root_texts, has_web_entry, start)


def scan_uploaded_files(folder_name: str, files: list[dict]) -> ScanReport:
    """Scan an in-memory list of files dropped/uploaded from the browser UI."""
    start = time.perf_counter()
    if not isinstance(files, list):
        raise ValueError("Invalid uploaded files payload.")

    normalized: list[tuple[str, str | None, int]] = []
    ignore_patterns: list[str] = []

    for item in files:
        raw_rel = str(item.get("path") or "").replace("\\", "/").lstrip("/")
        if not raw_rel:
            continue
        parts = PurePosixPath(raw_rel).parts
        if any(p in DEFAULT_SKIP_DIRS for p in parts[:-1]):
            continue
        content = item.get("content")
        size = int(item.get("size") or (len(content.encode("utf-8")) if isinstance(content, str) else 0))
        normalized.append((raw_rel, content if isinstance(content, str) else None, size))
        if raw_rel in (".gitignore", ".shipguardignore") and isinstance(content, str):
            ignore_patterns.extend(_parse_ignore_lines(content))

    text_files: list[tuple[str, str]] = []
    large_files: list[tuple[str, int]] = []
    all_paths: set[str] = set()
    root_texts: dict[str, str] = {}
    has_web_entry = False
    readiness_text_names = {
        "README.md", "readme.md", "README.rst", ".gitignore",
        "index.html", "public/index.html", "src/index.html",
    }

    for rel_posix, content, size in normalized:
        name = PurePosixPath(rel_posix).name
        if name != ".env" and _is_ignored(rel_posix, name, ignore_patterns):
            continue

        all_paths.add(rel_posix)
        ext = PurePosixPath(rel_posix).suffix.lower()
        if ext in (".html", ".htm"):
            has_web_entry = True

        if size >= LARGE_FILE_WARN_BYTES:
            large_files.append((rel_posix, size))
            continue

        if content is None or ext in BINARY_EXTENSIONS or size > MAX_FILE_BYTES:
            continue

        text_files.append((rel_posix, content))
        if rel_posix in readiness_text_names:
            root_texts[rel_posix] = content

    label = f"Dropped folder: {folder_name or 'project'}"
    return _build_report(label, text_files, large_files, all_paths, root_texts, has_web_entry, start)


def format_markdown_report(report: ScanReport) -> str:
    """Format a ScanReport as clean GitHub-flavored Markdown."""
    lines = [
        f"# ShipGuard Report — Score: {report.score}/100 (Grade {report.grade})",
        "",
        f"- **Target:** `{report.target_path}`",
        f"- **Scanned:** {report.files_scanned} files ({report.lines_scanned:,} lines) in {report.duration_ms} ms",
        f"- **Findings:** "
        f"{report.summary_by_severity.get('critical', 0)} critical, "
        f"{report.summary_by_severity.get('high', 0)} high, "
        f"{report.summary_by_severity.get('medium', 0)} medium, "
        f"{report.summary_by_severity.get('low', 0)} low",
        "",
        "## Launch Readiness Checklist",
        "",
    ]
    for chk in report.readiness_checks:
        icon = "✅" if chk["passed"] else "❌"
        lines.append(f"- {icon} **{chk['name']}**: {chk['detail']}")

    if report.findings:
        lines.extend(["", "## Findings", ""])
        for f in report.findings:
            loc = f"`{f.file}:{f.line}`" if f.line else f"`{f.file}`"
            lines.append(f"### [{f.severity.value.upper()}] {f.rule_id} — {f.title}")
            lines.append(f"- **Location:** {loc}")
            lines.append(f"- **Issue:** {f.message}")
            if f.snippet:
                lines.append(f"- **Snippet:** `{f.snippet}`")
            lines.append(f"- **Fix:** {f.fix_hint}")
            lines.append("")
    else:
        lines.extend(["", "🎉 **No issues detected! Ready to ship.**", ""])

    return "\n".join(lines)
