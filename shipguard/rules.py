"""Declarative rule definitions for secrets, security, anti-slop, and launch checks."""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Pattern

from .models import Category, Severity


@dataclass(frozen=True)
class LineRule:
    rule_id: str
    title: str
    severity: Severity
    category: Category
    pattern: Pattern[str]
    message: str
    fix_hint: str
    file_extensions: tuple[str, ...] = ()
    exclude_extensions: tuple[str, ...] = ()
    ignore_test_files: bool = False
    redact_match: bool = False


CODE_EXTENSIONS = (
    ".py", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs",
    ".go", ".rs", ".rb", ".php", ".java", ".kt", ".cs", ".sh", ".ps1",
)
WEB_EXTENSIONS = (".html", ".htm", ".jsx", ".tsx", ".vue", ".svelte")
CONFIG_AND_CODE = CODE_EXTENSIONS + (".json", ".yaml", ".yml", ".toml", ".env", ".ini", ".cfg", ".xml")

# Placeholders that commonly appear in docs/examples and should not be flagged as real secrets
SAFE_SECRET_MARKERS = (
    "example",
    "placeholder",
    "changeme",
    "replace_me",
    "dummy",
    "sample",
    "xxxx",
    "your_",
    "<your",
    "redacted",
)


def mask_secret(text: str) -> str:
    """Mask sensitive substrings so secrets are never echoed raw in reports."""
    if len(text) <= 10:
        return "*" * len(text)
    return f"{text[:4]}...{text[-4:]}"


LINE_RULES: tuple[LineRule, ...] = (
    # --- SECRETS ---
    LineRule(
        rule_id="SEC-001",
        title="Hardcoded API / Cloud Secret Key",
        severity=Severity.CRITICAL,
        category=Category.SECRETS,
        pattern=re.compile(
            r"(?:"
            r"sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}"
            r"|sk-ant-[A-Za-z0-9_-]{20,}"
            r"|AIza[0-9A-Za-z_-]{30,}"
            r"|AKIA[0-9A-Z]{16}"
            r"|gh[pousr]_[A-Za-z0-9]{24,}"
            r"|github_pat_[A-Za-z0-9_]{30,}"
            r"|xox[baprs]-[0-9A-Za-z-]{12,}"
            r"|sk_live_[0-9A-Za-z]{16,}"
            r")"
        ),
        message="Detected a token or cloud credential pattern committed directly in source.",
        fix_hint="Revoke/rotate this credential immediately and load it from environment variables.",
        redact_match=True,
    ),
    LineRule(
        rule_id="SEC-002",
        title="Private Key Block Committed",
        severity=Severity.CRITICAL,
        category=Category.SECRETS,
        pattern=re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"),
        message="Found a PEM/OpenSSH private key header in repository files.",
        fix_hint="Remove the private key from the repo, add *.pem/*.key to .gitignore, and rotate the key.",
        redact_match=True,
    ),
    LineRule(
        rule_id="SEC-003",
        title="Hardcoded Credential Assignment",
        severity=Severity.HIGH,
        category=Category.SECRETS,
        pattern=re.compile(
            r"""(?i)\b(?:api_key|apikey|secret_key|client_secret|db_password|database_password|auth_token|access_token|jwt_secret)\b\s*[:=]\s*['"][A-Za-z0-9/+=._-]{12,}['"]"""
        ),
        message="Sensitive variable appears to be assigned a hardcoded literal secret.",
        fix_hint="Move the secret into .env (gitignored) and reference os.environ / process.env.",
        exclude_extensions=(".md", ".txt", ".rst"),
        ignore_test_files=True,
        redact_match=True,
    ),
    LineRule(
        rule_id="SEC-004",
        title="Database URL with Embedded Password",
        severity=Severity.HIGH,
        category=Category.SECRETS,
        pattern=re.compile(
            r"(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^:\s'\"]+:[^@\s'\"]{4,}@[^\s'\"]+"
        ),
        message="Connection string contains an inline username and password.",
        fix_hint="Store the DSN in DATABASE_URL inside .env and document it in .env.example.",
        exclude_extensions=(".md",),
        redact_match=True,
    ),
    # --- SECURITY / AI-GENERATED BUGS ---
    LineRule(
        rule_id="VULN-001",
        title="Dynamic Code Execution (eval / exec)",
        severity=Severity.HIGH,
        category=Category.SECURITY,
        pattern=re.compile(r"(?<!\.)\b(?:eval|exec)\s*\("),
        message="Direct eval()/exec() can lead to arbitrary code execution if input is untrusted.",
        fix_hint="Replace with safe parsing (json.loads, ast.literal_eval, or explicit dispatch maps).",
        file_extensions=(".py", ".js", ".ts", ".jsx", ".tsx", ".php"),
        ignore_test_files=True,
    ),
    LineRule(
        rule_id="VULN-002",
        title="Shell Injection Risk (shell=True / child_process exec)",
        severity=Severity.HIGH,
        category=Category.SECURITY,
        pattern=re.compile(r"(?:subprocess\.\w+\([^\n]*shell\s*=\s*True|child_process\.exec\s*\()"),
        message="Invoking a shell with interpolated arguments enables command injection.",
        fix_hint="Pass an argument list with shell=False (Python) or use execFile/spawn (Node).",
        file_extensions=(".py", ".js", ".ts", ".mjs", ".cjs"),
        ignore_test_files=True,
    ),
    LineRule(
        rule_id="VULN-003",
        title="Potential SQL String Interpolation",
        severity=Severity.HIGH,
        category=Category.SECURITY,
        pattern=re.compile(
            r"""(?i)(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\b[^\n]*(?:\$\{|\+\s*\w+|\{\w+\}|%s\s*%)"""
        ),
        message="SQL query appears to concatenate or interpolate variables directly.",
        fix_hint="Use parameterized queries / prepared statements (e.g., cursor.execute(sql, (param,))).",
        file_extensions=CODE_EXTENSIONS,
        ignore_test_files=True,
    ),
    LineRule(
        rule_id="VULN-004",
        title="Unsafe HTML Injection (XSS Vector)",
        severity=Severity.HIGH,
        category=Category.SECURITY,
        pattern=re.compile(r"(?:dangerouslySetInnerHTML|\.innerHTML\s*=|document\.write\s*\()"),
        message="Direct DOM HTML injection risks Cross-Site Scripting (XSS) on untrusted content.",
        fix_hint="Use textContent / JSX escaping, or sanitize HTML via DOMPurify before rendering.",
        file_extensions=(".js", ".ts", ".jsx", ".tsx", ".html", ".vue", ".svelte"),
    ),
    LineRule(
        rule_id="VULN-005",
        title="TLS Certificate Verification Disabled",
        severity=Severity.HIGH,
        category=Category.SECURITY,
        pattern=re.compile(
            r"(?:verify\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0|InsecureSkipVerify\s*:\s*true|rejectUnauthorized\s*:\s*false)"
        ),
        message="Disabling TLS verification exposes requests to Man-in-the-Middle attacks.",
        fix_hint="Re-enable TLS certificate validation before shipping to production.",
        file_extensions=CONFIG_AND_CODE,
    ),
    LineRule(
        rule_id="VULN-006",
        title="Unsafe Deserialization (pickle / yaml.load)",
        severity=Severity.HIGH,
        category=Category.SECURITY,
        pattern=re.compile(r"(?:pickle\.loads?\s*\(|yaml\.load\s*\([^)]*(?!Loader\s*=\s*yaml\.SafeLoader))"),
        message="Untrusted pickle or un-scoped yaml.load() can execute arbitrary code during parsing.",
        fix_hint="Use json.loads() or yaml.safe_load() instead.",
        file_extensions=(".py",),
    ),
    LineRule(
        rule_id="VULN-007",
        title="Overly Permissive CORS Wildcard",
        severity=Severity.MEDIUM,
        category=Category.SECURITY,
        pattern=re.compile(
            r"""(?i)(?:Access-Control-Allow-Origin['"]?\s*[:=]\s*['"]\*['"]|allow_origins\s*=\s*\[\s*['"]\*['"]\s*\]|cors\s*\(\s*\))"""
        ),
        message="Wildcard CORS allows any external website to call your API from user browsers.",
        fix_hint="Restrict allowed origins to explicit production domains.",
        file_extensions=CODE_EXTENSIONS,
    ),
    LineRule(
        rule_id="VULN-008",
        title="Debug Mode Enabled in Code",
        severity=Severity.MEDIUM,
        category=Category.SECURITY,
        pattern=re.compile(r"(?:\bDEBUG\s*=\s*True\b|app\.run\([^\n]*debug\s*=\s*True)"),
        message="Leaving debug mode hardcoded to True can leak stack traces and interactive debuggers.",
        fix_hint="Read debug state from an environment variable defaulting to False.",
        file_extensions=(".py", ".js", ".ts"),
        ignore_test_files=True,
    ),
    # --- ANTI-AI-SLOP & QUALITY ---
    LineRule(
        rule_id="SLOP-001",
        title="Unresolved Placeholder / Dummy Key",
        severity=Severity.MEDIUM,
        category=Category.ANTI_SLOP,
        pattern=re.compile(
            r"""(?i)(?:your[-_ ]?(?:api[-_ ]?key|token|secret)[- ]?here|insert[-_ ]?key[-_ ]?here|replace[-_ ]?with[-_ ]?your|lorem\s+ipsum|acme\s+corp|my-awesome-app)"""
        ),
        message="Found template or AI-generated placeholder text left in the project.",
        fix_hint="Replace placeholder values with real copy or documented environment config.",
        ignore_test_files=True,
    ),
    LineRule(
        rule_id="SLOP-002",
        title="Leftover TODO / FIXME / HACK Marker",
        severity=Severity.LOW,
        category=Category.ANTI_SLOP,
        pattern=re.compile(r"(?:#|//|/\*|<!--)\s*(?:TODO|FIXME|XXX|HACK)\b[:\s]*(.*)"),
        message="Unfinished work marker found in codebase.",
        fix_hint="Resolve the TODO or convert it into a tracked GitHub Issue before release.",
        file_extensions=CODE_EXTENSIONS + (".html", ".css", ".md"),
        ignore_test_files=True,
    ),
    LineRule(
        rule_id="SLOP-003",
        title="AI-Generated Filler Prose in Docs/UI",
        severity=Severity.LOW,
        category=Category.ANTI_SLOP,
        pattern=re.compile(
            r"(?i)\b(?:delve into|in today's fast-paced|revolutionize your workflow|seamless synergy|unlock the full potential)\b"
        ),
        message="Detected generic AI marketing cliché that hurts developer trust.",
        fix_hint="Rewrite in crisp, concrete technical language showing what the tool actually does.",
        file_extensions=(".md", ".html", ".tsx", ".jsx"),
    ),
    LineRule(
        rule_id="SLOP-004",
        title="Hardcoded Localhost URL in Source",
        severity=Severity.LOW,
        category=Category.ANTI_SLOP,
        pattern=re.compile(r"""['"]https?://(?:localhost|127\.0\.0\.1):\d+[^'"]*['"]"""),
        message="Hardcoded localhost URL may break in production or for other developers.",
        fix_hint="Move base URLs into configuration or environment variables with a localhost fallback.",
        file_extensions=(".py", ".js", ".ts", ".jsx", ".tsx"),
        ignore_test_files=True,
    ),
    LineRule(
        rule_id="SLOP-005",
        title="Image Tag Missing Alt Attribute",
        severity=Severity.LOW,
        category=Category.ANTI_SLOP,
        pattern=re.compile(r"<img\b(?![^>]*\balt\s*=)[^>]*>", re.IGNORECASE),
        message="<img> element lacks an alt attribute, hurting accessibility and SEO.",
        fix_hint='Add a descriptive alt="..." attribute (or alt="" for decorative images).',
        file_extensions=WEB_EXTENSIONS,
    ),
)
