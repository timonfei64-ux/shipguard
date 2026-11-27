"""Data models for ShipGuard findings and scan reports."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def weight(self) -> int:
        return {
            Severity.CRITICAL: 18,
            Severity.HIGH: 10,
            Severity.MEDIUM: 5,
            Severity.LOW: 2,
            Severity.INFO: 0,
        }[self]

    @property
    def rank(self) -> int:
        return {
            Severity.CRITICAL: 0,
            Severity.HIGH: 1,
            Severity.MEDIUM: 2,
            Severity.LOW: 3,
            Severity.INFO: 4,
        }[self]


class Category(str, Enum):
    SECRETS = "secrets"
    SECURITY = "security"
    ANTI_SLOP = "anti_slop"
    LAUNCH = "launch"
    HYGIENE = "hygiene"


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: Severity
    category: Category
    message: str
    file: str = ""
    line: int = 0
    snippet: str = ""
    fix_hint: str = ""
    auto_fixable: bool = False

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        data["category"] = self.category.value
        return data


@dataclass
class ScanReport:
    target_path: str
    score: int
    grade: str
    files_scanned: int
    lines_scanned: int
    duration_ms: int
    findings: list[Finding] = field(default_factory=list)
    summary_by_severity: dict[str, int] = field(default_factory=dict)
    summary_by_category: dict[str, int] = field(default_factory=dict)
    readiness_checks: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_path": self.target_path,
            "score": self.score,
            "grade": self.grade,
            "files_scanned": self.files_scanned,
            "lines_scanned": self.lines_scanned,
            "duration_ms": self.duration_ms,
            "summary_by_severity": self.summary_by_severity,
            "summary_by_category": self.summary_by_category,
            "readiness_checks": self.readiness_checks,
            "findings": [f.to_dict() for f in self.findings],
        }
