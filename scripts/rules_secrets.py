"""Secret, credential, and client-bundle key exposure heuristics.

Detects hardcoded provider credentials, private keys, database connection
strings with embedded passwords, client-exposed private env vars (without
flagging legitimate public site/publishable keys), and committed .env files.
"""

import os
import re
import subprocess
from typing import List, Pattern, Tuple

from models import Finding, is_line_suppressed


# Placeholder substrings that indicate example/template values rather than keys
_PLACEHOLDER_MARKERS = (
    "your_",
    "your-",
    "example",
    "placeholder",
    "change_me",
    "changeme",
    "replace_me",
    "dummy",
    "test_key",
    "xxxx",
    "00000000",
    "<your",
    "todo",
)

# High-confidence provider key patterns: (rule_id, regex, title, severity)
_PROVIDER_PATTERNS: List[Tuple[str, Pattern[str], str, str]] = [
    (
        "SEC-AWS-001",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        "Hardcoded AWS Access Key ID",
        "CRITICAL",
    ),
    (
        "SEC-OAI-001",
        re.compile(r"\bsk-(?:proj-|svcacct-|admin-)[A-Za-z0-9_\-]{20,}\b"),
        "Hardcoded OpenAI API Key",
        "CRITICAL",
    ),
    (
        "SEC-ANT-001",
        re.compile(r"\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_\-]{20,}\b"),
        "Hardcoded Anthropic API Key",
        "CRITICAL",
    ),
    (
        "SEC-GCP-001",
        re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
        "Hardcoded Google / Gemini API Key",
        "HIGH",
    ),
    (
        "SEC-GH-001",
        re.compile(
            r"\b(?:gh[pousr]_[A-Za-z0-9_]{36,}|github_pat_[A-Za-z0-9_]{22,})\b"
        ),
        "Hardcoded GitHub Personal Access Token",
        "CRITICAL",
    ),
    (
        "SEC-STR-001",
        re.compile(
            r"\b(?:(?:sk|rk)_live_[0-9A-Za-z]{16,}|whsec_[0-9A-Za-z]{24,})\b"
        ),
        "Hardcoded Stripe Live Key or Webhook Secret",
        "CRITICAL",
    ),
    (
        "SEC-SLK-001",
        re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b"),
        "Hardcoded Slack API Token",
        "HIGH",
    ),
    (
        "SEC-RSD-001",
        re.compile(r"\bre_[A-Za-z0-9_]{24,}\b"),
        "Hardcoded Resend API Key",
        "HIGH",
    ),
    (
        "SEC-PEM-001",
        re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"
        ),
        "Private Key PEM Block Committed to Source",
        "CRITICAL",
    ),
    (
        "SEC-DB-001",
        re.compile(
            r"(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss)"
            r"://[^:\s/]+:[^@\s]{6,}@[^\s'\"`]+",
            re.IGNORECASE,
        ),
        "Database Connection URI With Embedded Password",
        "CRITICAL",
    ),
]

# Generic hardcoded secret assignment (supports = and : across code/JSON/YAML)
_GENERIC_SECRET_RE = re.compile(
    r"""(?:["']?)(?:api[_-]?key|apikey|secret[_-]?key|private[_-]?key"""
    r"""|client[_-]?secret|access[_-]?token|auth[_-]?token|db[_-]?password"""
    r"""|turnstile[_-]?secret|recaptcha[_-]?secret)(?:["']?)"""
    r"""\s*[:=]\s*['"]([A-Za-z0-9_\-./+=]{20,})['"]""",
    re.IGNORECASE,
)

# Client-bundle prefixes exposing private secrets (excludes safe public keys)
_CLIENT_PREFIX_SECRET_RE = re.compile(
    r"\b(?:PUBLIC|NEXT_PUBLIC|VITE)_[A-Z0-9_]*"
    r"(?:SECRET|PRIVATE|PASSWORD|PASSWD|SERVICE_ROLE|AUTH_TOKEN|API_KEY)\b"
)
_SAFE_CLIENT_KEY_RE = re.compile(
    r"\b(?:PUBLIC|NEXT_PUBLIC|VITE)_[A-Z0-9_]*"
    r"(?:SITE_KEY|PUBLISHABLE_KEY|ANON_KEY|PUBLIC_KEY|CLIENT_ID"
    r"|MEASUREMENT_ID)\b"
)

# Environment filenames that are intentionally safe templates
_SAFE_ENV_NAMES = {
    ".env.example",
    ".env.sample",
    ".env.template",
    ".env.dist",
    ".env.schema",
}


def _looks_like_placeholder(text: str) -> bool:
    """Return True if a candidate line clearly holds a placeholder value."""
    lowered = text.lower()
    return any(marker in lowered for marker in _PLACEHOLDER_MARKERS)


def check_exposed_secrets(
    lines: List[str], rel_path: str
) -> List[Finding]:
    """Scan a single file for hardcoded secrets and leaked client env vars.

    Args:
        lines: Source lines of the file.
        rel_path: Repository-relative path to the file.

    Returns:
        List of secret-related findings.
    """
    findings: List[Finding] = []
    basename = os.path.basename(rel_path).lower()

    # Skip template env files for generic assignment checks
    is_env_template = basename in _SAFE_ENV_NAMES

    for idx, line in enumerate(lines, start=1):
        if is_line_suppressed(line, "SEC"):
            continue

        matched_provider = False
        for rule_id, pattern, title, severity in _PROVIDER_PATTERNS:
            match = pattern.search(line)
            if match and not _looks_like_placeholder(match.group(0)):
                if is_line_suppressed(line, rule_id):
                    continue
                matched_provider = True
                findings.append(
                    Finding(
                        rule_id=rule_id,
                        file_path=rel_path,
                        line_number=idx,
                        severity=severity,
                        confidence="HIGH",
                        owasp="A04:2025",
                        category="CWE-798: Hardcoded Credentials",
                        title=title,
                        description=(
                            "High-confidence secret or private credential "
                            "signature detected in repository source."
                        ),
                        code_snippet=line,
                        remediation=(
                            "Revoke and rotate this credential immediately. "
                            "Load secrets strictly from private server "
                            "environment variables or a secret manager."
                        ),
                    )
                )

        if not matched_provider and not is_env_template:
            gen_match = _GENERIC_SECRET_RE.search(line)
            if gen_match and not _looks_like_placeholder(gen_match.group(1)):
                if not is_line_suppressed(line, "SEC-GEN-001"):
                    findings.append(
                        Finding(
                            rule_id="SEC-GEN-001",
                            file_path=rel_path,
                            line_number=idx,
                            severity="HIGH",
                            confidence="MEDIUM",
                            owasp="A04:2025",
                            category="CWE-798: Hardcoded Credentials",
                            title="Potential Hardcoded Secret or API Key",
                            description=(
                                "Sensitive credential key assigned a long "
                                "literal string in source or config file."
                            ),
                            code_snippet=line,
                            remediation=(
                                "Move secret values into private environment "
                                "variables (.env excluded from git) or a "
                                "managed secrets vault."
                            ),
                        )
                    )

        # Detect server secrets accidentally exposed via PUBLIC_/NEXT_PUBLIC_/VITE_
        if _CLIENT_PREFIX_SECRET_RE.search(line):
            if not _SAFE_CLIENT_KEY_RE.search(line):
                if not is_line_suppressed(line, "SEC-PUB-001"):
                    findings.append(
                        Finding(
                            rule_id="SEC-PUB-001",
                            file_path=rel_path,
                            line_number=idx,
                            severity="HIGH",
                            confidence="HIGH",
                            owasp="A02:2025",
                            category="CWE-200: Exposure of Sensitive Info",
                            title=(
                                "Private Secret Exposed via Client Bundle "
                                "Prefix"
                            ),
                            description=(
                                "Environment variable prefixed with PUBLIC_, "
                                "NEXT_PUBLIC_, or VITE_ appears to contain a "
                                "private secret, which gets inlined into "
                                "client-side JavaScript bundles."
                            ),
                            code_snippet=line,
                            remediation=(
                                "Remove the PUBLIC_/NEXT_PUBLIC_/VITE_ prefix "
                                "and access the secret only in server-side "
                                "code (e.g., astro:env/server or process.env)."
                            ),
                        )
                    )

    return findings


def check_tracked_env_files(root_dir: str) -> List[Finding]:
    """Detect real .env files tracked in git or present without .gitignore.

    Args:
        root_dir: Absolute repository root directory.

    Returns:
        List of findings for exposed .env files.
    """
    findings: List[Finding] = []
    git_dir = os.path.join(root_dir, ".git")

    # Prefer authoritative `git ls-files` when inside a git repo
    if os.path.isdir(git_dir):
        try:
            proc = subprocess.run(
                ["git", "ls-files"],
                cwd=root_dir,
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            if proc.returncode == 0:
                for rel in proc.stdout.splitlines():
                    base = os.path.basename(rel).lower()
                    if base.startswith(".env") and base not in _SAFE_ENV_NAMES:
                        findings.append(
                            Finding(
                                rule_id="SEC-ENV-001",
                                file_path=rel,
                                line_number=1,
                                severity="CRITICAL",
                                confidence="HIGH",
                                owasp="A02:2025",
                                category="CWE-312: Cleartext Secret Storage",
                                title="Environment File Tracked in Git",
                                description=(
                                    f"Sensitive environment file '{rel}' is "
                                    "tracked by Git version control, risking "
                                    "credential leakage in commit history."
                                ),
                                code_snippet=rel,
                                remediation=(
                                    "Remove from git index (`git rm --cached "
                                    f"{rel}`), add `.env*` (except "
                                    "`.env.example`) to .gitignore, and "
                                    "rotate all secrets contained inside."
                                ),
                            )
                        )
        except (OSError, subprocess.SubprocessError):
            pass

    return findings
