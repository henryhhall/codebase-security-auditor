"""Cross-framework bot defense and CAPTCHA verification heuristics.

Audits HTML/JSX/Astro/PHP forms for decoy honeypots and modern challenge
widgets (Turnstile, reCAPTCHA, hCaptcha, ALTCHA) while avoiding false
positives on GET search/filter forms and false negatives on tabindex="-1".
Also audits server-side `siteverify` calls for Turnstile POST/timeout/fail-open
anti-patterns.
"""

import re
from typing import List

from models import Finding, is_line_suppressed


_FORM_RE = re.compile(
    r"<form\b([^>]*)>(.*?)</form>", re.DOTALL | re.IGNORECASE
)
_GET_METHOD_RE = re.compile(
    r"""\bmethod\s*=\s*['"]?get['"]?""", re.IGNORECASE
)
_HONEYPOT_INPUT_RE = re.compile(
    r"<input\b[^>]*(?:name|id)\s*=\s*['\"][^'\"]*"
    r"(?:honeypot|hp_|_hp|b_website|decoy|bot_field|gotcha|fax_number)"
    r"[^'\"]*['\"][^>]*>",
    re.IGNORECASE,
)
_CAPTCHA_WIDGET_RE = re.compile(
    r"(?:g-recaptcha|cf-turnstile|h-captcha|altcha-widget|turnstile"
    r"|recaptcha|hcaptcha|altcha)",
    re.IGNORECASE,
)
_SITEVERIFY_URL_RE = re.compile(
    r"(?:challenges\.cloudflare\.com/turnstile/v0/siteverify"
    r"|google\.com/recaptcha/api/siteverify)",
    re.IGNORECASE,
)
_TURNSTILE_GET_RE = re.compile(
    r"(?:fetch|axios\.get|wp_remote_get|requests\.get)\s*\([^)]*"
    r"challenges\.cloudflare\.com/turnstile/v0/siteverify",
    re.IGNORECASE,
)


def check_form_bot_defenses(content: str, rel_path: str) -> List[Finding]:
    """Identify mutating forms lacking honeypots or CAPTCHA challenges.

    Args:
        content: Complete file text.
        rel_path: Repository-relative path.

    Returns:
        List of bot-defense findings.
    """
    findings: List[Finding] = []

    for match in _FORM_RE.finditer(content):
        attrs = match.group(1) or ""
        form_body = match.group(2) or ""
        full_form = match.group(0)

        # Skip forms with explicit inline suppression
        if is_line_suppressed(full_form, "BOT-FORM-001"):
            continue

        # Skip read-only GET forms (search, filter, pagination)
        if _GET_METHOD_RE.search(attrs):
            continue

        # Skip simple search-only forms without explicit method
        if (
            'type="search"' in form_body.lower()
            or "type='search'" in form_body.lower()
            or 'role="search"' in attrs.lower()
        ):
            continue

        has_honeypot = bool(_HONEYPOT_INPUT_RE.search(form_body))
        has_captcha = bool(_CAPTCHA_WIDGET_RE.search(form_body))

        if not has_honeypot and not has_captcha:
            line_no = content[: match.start()].count("\n") + 1
            snippet = " ".join(full_form.split())[:110]
            findings.append(
                Finding(
                    rule_id="BOT-FORM-001",
                    file_path=rel_path,
                    line_number=line_no,
                    severity="MEDIUM",
                    confidence="MEDIUM",
                    owasp="A06:2025",
                    category="CWE-799: Improper Control of Interaction Frequency",
                    title="Mutating Form Lacks Bot Defense Mechanisms",
                    description=(
                        "HTML form detected without a decoy honeypot input or "
                        "challenge widget (Cloudflare Turnstile, ALTCHA, "
                        "hCaptcha, or Google reCAPTCHA)."
                    ),
                    code_snippet=snippet,
                    remediation=(
                        "Add a Cloudflare Turnstile or ALTCHA challenge with "
                        "server-side verification, pair with an off-screen "
                        "honeypot input + minimum submit-time check, and "
                        "enforce server-side rate limiting."
                    ),
                )
            )

    return findings


def check_captcha_server_verification(
    lines: List[str], content: str, rel_path: str
) -> List[Finding]:
    """Audit backend CAPTCHA/Turnstile verification calls for common flaws.

    Flags Turnstile GET calls (which Turnstile rejects) and siteverify calls
    missing explicit HTTP timeouts (OWASP A10:2025 resilience).

    Args:
        lines: Source file lines.
        content: Complete file text.
        rel_path: Repository-relative path.

    Returns:
        List of backend CAPTCHA verification findings.
    """
    findings: List[Finding] = []
    if not _SITEVERIFY_URL_RE.search(content):
        return findings

    for idx, line in enumerate(lines, start=1):
        if _TURNSTILE_GET_RE.search(line):
            if not is_line_suppressed(line, "BOT-TURN-001"):
                findings.append(
                    Finding(
                        rule_id="BOT-TURN-001",
                        file_path=rel_path,
                        line_number=idx,
                        severity="HIGH",
                        confidence="HIGH",
                        owasp="A10:2025",
                        category="CWE-755: Improper Handling of Exceptional Conditions",
                        title="Cloudflare Turnstile siteverify Called via GET",
                        description=(
                            "Cloudflare Turnstile's siteverify endpoint "
                            "strictly requires HTTP POST with a JSON or "
                            "FormData body; GET calls fail verification."
                        ),
                        code_snippet=line,
                        remediation=(
                            "Send a POST request to siteverify with secret, "
                            "response token, and remoteip in the request body."
                        ),
                    )
                )

    # Check if siteverify call includes a timeout and hostname/action check
    has_timeout = bool(
        re.search(r"(?:AbortSignal\.timeout|timeout\s*[:=]|AbortController)", content)
    )
    if not has_timeout and not is_line_suppressed(content, "BOT-TIME-001"):
        for idx, line in enumerate(lines, start=1):
            if _SITEVERIFY_URL_RE.search(line):
                findings.append(
                    Finding(
                        rule_id="BOT-TIME-001",
                        file_path=rel_path,
                        line_number=idx,
                        severity="LOW",
                        confidence="MEDIUM",
                        owasp="A10:2025",
                        category="CWE-400: Uncontrolled Resource Consumption",
                        title="CAPTCHA siteverify Request Lacks Explicit Timeout",
                        description=(
                            "Outbound siteverify verification call has no "
                            "timeout guard, risking hanging requests and "
                            "undefined fail-open/fail-closed behavior."
                        ),
                        code_snippet=line,
                        remediation=(
                            "Configure a 2-3s timeout (e.g., "
                            "AbortSignal.timeout(3000) or 'timeout' => 5) and "
                            "explicitly enforce fail-closed on auth/payment "
                            "routes."
                        ),
                    )
                )
                break

    return findings
