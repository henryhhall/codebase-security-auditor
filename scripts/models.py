"""Data models, secret redaction, and output formatters for security audits.

Provides the Finding data structure mapped to OWASP Top 10:2025, inline
suppression helpers, secret redaction, and CLI / JSON / SARIF 2.1.0 output
formatters using only the Python standard library.
"""

import json
import re
from dataclasses import dataclass
from typing import Any, Dict, List


# Ordered severity levels from highest to lowest risk
SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]

# Numeric rank used for --fail-on threshold comparisons
SEVERITY_RANK = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "INFO": 0,
}

# Mapping from internal severity to SARIF 2.1.0 result level
SARIF_LEVEL_MAP = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
}

# Patterns redacted automatically from snippets before display or export
_REDACT_PATTERNS = [
    # High-confidence provider key prefixes
    re.compile(
        r"\b("
        r"AKIA[0-9A-Z]{16}"
        r"|sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,}"
        r"|sk-ant-(?:api\d{2}-)?[A-Za-z0-9_\-]{20,}"
        r"|AIza[0-9A-Za-z\-_]{35}"
        r"|gh[pousr]_[A-Za-z0-9_]{36,}"
        r"|github_pat_[A-Za-z0-9_]{22,}"
        r"|(?:sk|rk)_live_[0-9A-Za-z]{16,}"
        r"|whsec_[0-9A-Za-z]{24,}"
        r"|xox[baprs]-[0-9A-Za-z\-]{10,}"
        r"|re_[A-Za-z0-9_]{20,}"
        r")\b"
    ),
    # Embedded credentials in database URIs (scheme://user:password@host)
    re.compile(
        r"((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss)"
        r"://[^:\s/]+:)([^@\s]+)(@)",
        re.IGNORECASE,
    ),
    # Generic secret/password assignments
    re.compile(
        r"((?:api[_-]?key|secret[_-]?key|private[_-]?key|client[_-]?secret"
        r"|access[_-]?token|auth[_-]?token|password|passwd)"
        r"\s*[:=]\s*['\"]?)([A-Za-z0-9_\-./+=]{12,})(['\"]?)",
        re.IGNORECASE,
    ),
]


def _mask_token(value: str) -> str:
    """Return a safely masked token keeping at most 4 leading characters."""
    if len(value) <= 8:
        return "[REDACTED]"
    return f"{value[:4]}...{value[-2:]}[REDACTED]"


def redact_secrets(text: str) -> str:
    """Redact potential credentials from code snippets before reporting.

    Args:
        text: Raw source code line or excerpt.

    Returns:
        Snippet with detected secret material masked.
    """
    if not text:
        return ""

    redacted = _REDACT_PATTERNS[0].sub(
        lambda m: _mask_token(m.group(1)), text
    )
    redacted = _REDACT_PATTERNS[1].sub(r"\1[REDACTED]\3", redacted)
    redacted = _REDACT_PATTERNS[2].sub(
        lambda m: f"{m.group(1)}{_mask_token(m.group(2))}{m.group(3)}",
        redacted,
    )
    return redacted


def is_line_suppressed(line: str, rule_id: str = "") -> bool:
    """Check whether a source line carries an inline audit suppression marker.

    Supports `# security-audit-ignore`, `// security-audit-ignore`, and
    `<!-- security-audit-ignore` with an optional specific rule ID.

    Args:
        line: Source line text.
        rule_id: Optional rule identifier to match selective suppression.

    Returns:
        True if the line suppresses this finding.
    """
    match = re.search(
        r"security-audit-ignore(?:\s*:\s*([A-Za-z0-9_,\-\s]+))?",
        line,
        re.IGNORECASE,
    )
    if not match:
        return False

    specified = match.group(1)
    if not specified or not rule_id:
        return True

    allowed = {tok.strip().upper() for tok in specified.split(",") if tok.strip()}
    return rule_id.upper() in allowed


@dataclass
class Finding:
    """Represents an individual security finding identified by the scanner."""

    file_path: str
    line_number: int
    severity: str
    category: str
    title: str
    description: str
    code_snippet: str
    remediation: str
    rule_id: str = "GEN-000"
    confidence: str = "MEDIUM"
    owasp: str = "A02:2025"

    def __post_init__(self) -> None:
        """Normalize fields and redact any secrets in code_snippet."""
        self.severity = self.severity.upper()
        self.confidence = self.confidence.upper()
        self.file_path = self.file_path.replace("\\", "/")
        self.code_snippet = redact_secrets(self.code_snippet.strip())

    def to_dict(self) -> Dict[str, Any]:
        """Convert finding into a JSON-serializable dictionary."""
        return {
            "rule_id": self.rule_id,
            "file_path": self.file_path,
            "line_number": self.line_number,
            "severity": self.severity,
            "confidence": self.confidence,
            "owasp": self.owasp,
            "category": self.category,
            "title": self.title,
            "description": self.description,
            "code_snippet": self.code_snippet,
            "remediation": self.remediation,
        }


def format_cli_report(findings: List[Finding]) -> str:
    """Render findings as a human-readable CLI report grouped by severity.

    Args:
        findings: List of identified security findings.

    Returns:
        Formatted multiline report string.
    """
    separator = "=" * 78
    sub_sep = "-" * 78
    out: List[str] = [
        separator,
        " CODEBASE SECURITY AUDITOR - STATIC PRE-SCAN HEURISTICS REPORT",
        separator,
    ]

    if not findings:
        out.append("\n[OK] No immediate static security heuristics flagged.")
        out.append(separator)
        return "\n".join(out)

    grouped: Dict[str, List[Finding]] = {s: [] for s in SEVERITY_ORDER}
    for finding in findings:
        grouped.get(finding.severity, grouped["INFO"]).append(finding)

    for sev in SEVERITY_ORDER:
        items = grouped[sev]
        if not items:
            continue

        out.append(f"\n>>> {sev} FINDINGS ({len(items)})")
        out.append(sub_sep)

        for item in items:
            out.append(
                f"[{item.severity}] ({item.rule_id} | {item.owasp} | "
                f"Confidence: {item.confidence}) {item.title}"
            )
            out.append(f"  Location:    {item.file_path}:{item.line_number}")
            out.append(f"  Category:    {item.category}")
            out.append(f"  Mechanism:   {item.description}")
            if item.code_snippet:
                out.append(f"  Code:        {item.code_snippet[:100]}")
            out.append(f"  Remediation: {item.remediation}")
            out.append("")

    out.append(separator)
    out.append(
        f"TOTAL FINDINGS: {len(findings)} "
        f"(Critical: {len(grouped['CRITICAL'])}, "
        f"High: {len(grouped['HIGH'])}, "
        f"Medium: {len(grouped['MEDIUM'])}, "
        f"Low: {len(grouped['LOW'])}, "
        f"Info: {len(grouped['INFO'])})"
    )
    out.append(separator)
    return "\n".join(out)


def format_json_report(findings: List[Finding]) -> str:
    """Serialize findings as formatted JSON."""
    return json.dumps([f.to_dict() for f in findings], indent=2)


def format_sarif_report(findings: List[Finding]) -> str:
    """Serialize findings into SARIF 2.1.0 format for CI/CD & IDE tooling.

    Args:
        findings: List of identified security findings.

    Returns:
        SARIF 2.1.0 JSON string.
    """
    rules_by_id: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []

    for finding in findings:
        if finding.rule_id not in rules_by_id:
            rules_by_id[finding.rule_id] = {
                "id": finding.rule_id,
                "name": finding.title,
                "shortDescription": {"text": finding.title},
                "fullDescription": {"text": finding.description},
                "help": {"text": finding.remediation},
                "properties": {
                    "category": finding.category,
                    "owasp": finding.owasp,
                    "security-severity": _sarif_numeric_severity(
                        finding.severity
                    ),
                },
            }

        results.append(
            {
                "ruleId": finding.rule_id,
                "level": SARIF_LEVEL_MAP.get(finding.severity, "note"),
                "message": {
                    "text": (
                        f"{finding.description} "
                        f"Remediation: {finding.remediation}"
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding.file_path},
                            "region": {
                                "startLine": max(1, finding.line_number),
                                "snippet": {"text": finding.code_snippet},
                            },
                        }
                    }
                ],
                "properties": {
                    "severity": finding.severity,
                    "confidence": finding.confidence,
                    "owasp": finding.owasp,
                    "category": finding.category,
                },
            }
        )

    sarif_doc = {
        "$schema": (
            "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/"
            "main/sarif-2.1/schema/sarif-schema-2.1.0.json"
        ),
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Codebase Security Auditor",
                        "version": "2.0.0",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2)


def _sarif_numeric_severity(severity: str) -> str:
    """Map severity string to SARIF security-severity numeric scale."""
    mapping = {
        "CRITICAL": "9.5",
        "HIGH": "8.0",
        "MEDIUM": "5.5",
        "LOW": "3.0",
        "INFO": "1.0",
    }
    return mapping.get(severity.upper(), "1.0")
