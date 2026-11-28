"""Astro (SSG, SSR, Actions, Middleware, Config) security heuristics.

Covers:
- Unsanitized set:html markup injection
- Dynamic tag / JSX <script>/<style> interpolation XSS patterns
- Astro Actions (src/actions/) and API routes (src/pages/api/) mutation checks
  with webhook & authenticated-route false-positive filtering
- astro.config.* hardening (security.checkOrigin, CSP, permissive image hosts)
- src/middleware.* path-prefix boundary bugs (e.g. startsWith('/admin'))
"""

import os
import re
from typing import List

from models import Finding, is_line_suppressed


_SET_HTML_RE = re.compile(r"set:html\s*=")
_SANITIZER_RE = re.compile(
    r"(?:sanitize|DOMPurify|dompurify|escape|marked\.parse|clean)",
    re.IGNORECASE,
)
_ASTRO_MUTATION_EXPORT_RE = re.compile(
    r"export\s+(?:const|async\s+function|function)\s+"
    r"(POST|PUT|PATCH|DELETE|ALL)\b"
)
_WEBHOOK_OR_AUTH_GUARD_RE = re.compile(
    r"(?:stripe-signature|svix-signature|x-hub-signature|verifyWebhook"
    r"|createHmac|timingSafeEqual|locals\.user|locals\.auth|getSession"
    r"|auth\(|requireAuth|Authorization|Bearer\s)",
    re.IGNORECASE,
)
_BOT_OR_RATELIMIT_RE = re.compile(
    r"(?:hp_|honeypot|siteverify|turnstile|recaptcha|altcha|hcaptcha"
    r"|rateLimit|ratelimit|Ratelimit)",
    re.IGNORECASE,
)
_UNSAFE_PREFIX_CHECK_RE = re.compile(
    r"pathname\.startsWith\s*\(\s*['\"]/"
    r"(?:admin|dashboard|account|api|internal)['\"]\s*\)"
)


def check_astro_file(
    lines: List[str], content: str, rel_path: str, ext: str
) -> List[Finding]:
    """Run Astro-specific static checks on templates, routes, actions, config.

    Args:
        lines: Source file lines.
        content: Complete file text.
        rel_path: Repository-relative path.
        ext: Lowercase file extension.

    Returns:
        List of Astro security findings.
    """
    findings: List[Finding] = []
    norm_path = rel_path.replace("\\", "/")
    basename = os.path.basename(norm_path).lower()

    if basename.startswith("astro.config."):
        findings.extend(_check_astro_config(lines, content, norm_path))

    if ext == ".astro":
        findings.extend(_check_astro_template(lines, norm_path))

    if "src/pages/api/" in norm_path and ext in {
        ".ts",
        ".js",
        ".mts",
        ".mjs",
    }:
        findings.extend(_check_astro_api_route(lines, content, norm_path))

    if "src/actions/" in norm_path and ext in {".ts", ".js", ".mts", ".mjs"}:
        findings.extend(_check_astro_actions(lines, content, norm_path))

    if norm_path.endswith("src/middleware.ts") or norm_path.endswith(
        "src/middleware.js"
    ):
        findings.extend(_check_astro_middleware(lines, norm_path))

    return findings


def _check_astro_template(
    lines: List[str], rel_path: str
) -> List[Finding]:
    """Audit .astro files for set:html and raw script/style interpolation."""
    findings: List[Finding] = []
    for idx, line in enumerate(lines, start=1):
        if _SET_HTML_RE.search(line) and not _SANITIZER_RE.search(line):
            if not is_line_suppressed(line, "ASTRO-XSS-001"):
                findings.append(
                    Finding(
                        rule_id="ASTRO-XSS-001",
                        file_path=rel_path,
                        line_number=idx,
                        severity="HIGH",
                        confidence="HIGH",
                        owasp="A05:2025",
                        category="CWE-79: Cross-Site Scripting (XSS)",
                        title="Unsanitized HTML Injection via Astro set:html",
                        description=(
                            "Astro's set:html directive injects raw markup. "
                            "Untrusted user, API, or CMS data passed without "
                            "server-side sanitization enables XSS."
                        ),
                        code_snippet=line,
                        remediation=(
                            "Sanitize dynamic HTML with sanitize-html or "
                            "isomorphic-dompurify before rendering with "
                            "set:html, and enforce a strict CSP."
                        ),
                    )
                )

        # Flag inline <script is:inline> interpolating Astro expressions
        if re.search(r"<script\b[^>]*is:inline[^>]*>.*\{", line, re.I):
            if not is_line_suppressed(line, "ASTRO-XSS-002"):
                findings.append(
                    Finding(
                        rule_id="ASTRO-XSS-002",
                        file_path=rel_path,
                        line_number=idx,
                        severity="HIGH",
                        confidence="MEDIUM",
                        owasp="A05:2025",
                        category="CWE-79: Cross-Site Scripting (XSS)",
                        title="Dynamic Interpolation Inside Inline Astro Script",
                        description=(
                            "Interpolating dynamic values directly inside "
                            "<script is:inline> can break out of script "
                            "context and execute attacker JavaScript."
                        ),
                        code_snippet=line,
                        remediation=(
                            "Pass data safely via data-* attributes or "
                            "JSON-serialized application/json script tags "
                            "with '</' escaped, rather than inline script "
                            "interpolation."
                        ),
                    )
                )

    return findings


def _check_astro_config(
    lines: List[str], content: str, rel_path: str
) -> List[Finding]:
    """Audit astro.config.* for disabled CSRF origin checks and SSRF/CSP."""
    findings: List[Finding] = []

    for idx, line in enumerate(lines, start=1):
        if re.search(r"checkOrigin\s*:\s*false", line):
            if not is_line_suppressed(line, "ASTRO-CFG-001"):
                findings.append(
                    Finding(
                        rule_id="ASTRO-CFG-001",
                        file_path=rel_path,
                        line_number=idx,
                        severity="CRITICAL",
                        confidence="HIGH",
                        owasp="A01:2025",
                        category="CWE-352: Cross-Site Request Forgery (CSRF)",
                        title="Astro Built-In CSRF Protection Disabled",
                        description=(
                            "security.checkOrigin is explicitly set to false, "
                            "exposing SSR form endpoints and Astro Actions to "
                            "cross-site request forgery."
                        ),
                        code_snippet=line,
                        remediation=(
                            "Set `security: { checkOrigin: true }` (or remove "
                            "the override) and verify middleware ordering in "
                            "custom server pipelines."
                        ),
                    )
                )

        if re.search(r"hostname\s*:\s*['\"]\*\*['\"]", line):
            if not is_line_suppressed(line, "ASTRO-CFG-002"):
                findings.append(
                    Finding(
                        rule_id="ASTRO-CFG-002",
                        file_path=rel_path,
                        line_number=idx,
                        severity="HIGH",
                        confidence="HIGH",
                        owasp="A01:2025",
                        category="CWE-918: Server-Side Request Forgery (SSRF)",
                        title="Wildcard Remote Image Hostname in astro.config",
                        description=(
                            "image.remotePatterns allows wildcard '**' "
                            "hostnames, letting Astro's /_image proxy fetch "
                            "arbitrary external or internal URLs."
                        ),
                        code_snippet=line,
                        remediation=(
                            "Restrict image.domains / image.remotePatterns to "
                            "explicit trusted HTTPS hostnames."
                        ),
                    )
                )

    is_ssr = bool(
        re.search(r"output\s*:\s*['\"](?:server|hybrid)['\"]", content)
        or "adapter:" in content
    )
    if is_ssr and not re.search(r"\bcsp\s*:", content):
        if not is_line_suppressed(content, "ASTRO-CFG-003"):
            findings.append(
                Finding(
                    rule_id="ASTRO-CFG-003",
                    file_path=rel_path,
                    line_number=1,
                    severity="LOW",
                    confidence="MEDIUM",
                    owasp="A02:2025",
                    category="CWE-693: Protection Mechanism Failure",
                    title="Content Security Policy Not Configured in Astro SSR",
                    description=(
                        "SSR Astro configuration does not enable built-in CSP "
                        "(security.csp / experimental.csp). Verify whether a "
                        "strict CSP is set via middleware or edge headers."
                    ),
                    code_snippet="astro.config",
                    remediation=(
                        "Enable Astro's CSP support or inject strict "
                        "Content-Security-Policy headers in src/middleware.ts."
                    ),
                )
            )

    return findings


def _check_astro_api_route(
    lines: List[str], content: str, rel_path: str
) -> List[Finding]:
    """Audit Astro API mutation routes while filtering webhooks/auth routes."""
    findings: List[Finding] = []
    match = _ASTRO_MUTATION_EXPORT_RE.search(content)
    if not match:
        return findings

    if is_line_suppressed(content, "ASTRO-API-001"):
        return findings

    # Authenticated internal routes and signed webhooks do not need CAPTCHA
    if _WEBHOOK_OR_AUTH_GUARD_RE.search(content):
        return findings

    if not _BOT_OR_RATELIMIT_RE.search(content):
        line_no = content[: match.start()].count("\n") + 1
        findings.append(
            Finding(
                rule_id="ASTRO-API-001",
                file_path=rel_path,
                line_number=line_no,
                severity="MEDIUM",
                confidence="MEDIUM",
                owasp="A01:2025",
                category="CWE-306 / Bot Defense: Unprotected Mutation API",
                title=(
                    f"Astro {match.group(1)} API Route Lacks Auth, Bot "
                    "Defense, or Rate Limiting"
                ),
                description=(
                    "State-changing route in src/pages/api/ shows no session "
                    "auth check, webhook signature check, CAPTCHA/honeypot, "
                    "or rate limiting."
                ),
                code_snippet=lines[line_no - 1] if line_no <= len(lines) else "",
                remediation=(
                    "Enforce authentication/authorization (for private "
                    "routes), webhook HMAC verification (for webhooks), or "
                    "Turnstile + honeypot + rate limiting (for public forms)."
                ),
            )
        )

    return findings


def _check_astro_actions(
    lines: List[str], content: str, rel_path: str
) -> List[Finding]:
    """Audit Astro Actions (src/actions/) for schema validation & guards."""
    findings: List[Finding] = []
    for idx, line in enumerate(lines, start=1):
        if "defineAction(" not in line:
            continue
        if is_line_suppressed(line, "ASTRO-ACT-001"):
            continue
        window = "".join(lines[idx - 1 : min(len(lines), idx + 15)])
        if "input:" not in window:
            findings.append(
                Finding(
                    rule_id="ASTRO-ACT-001",
                    file_path=rel_path,
                    line_number=idx,
                    severity="MEDIUM",
                    confidence="MEDIUM",
                    owasp="A05:2025",
                    category="CWE-20: Improper Input Validation",
                    title="Astro Action Missing Zod Input Schema",
                    description=(
                        "defineAction() appears to omit an explicit Zod "
                        "`input` schema, bypassing Astro's server-side "
                        "type validation."
                    ),
                    code_snippet=line,
                    remediation=(
                        "Define a strict Zod `input: z.object({...})` schema "
                        "and enforce auth/bot checks inside the Action handler."
                    ),
                )
            )
    return findings


def _check_astro_middleware(
    lines: List[str], rel_path: str
) -> List[Finding]:
    """Detect path-prefix boundary bugs in Astro middleware auth guards."""
    findings: List[Finding] = []
    for idx, line in enumerate(lines, start=1):
        if _UNSAFE_PREFIX_CHECK_RE.search(line):
            if not is_line_suppressed(line, "ASTRO-MW-001"):
                findings.append(
                    Finding(
                        rule_id="ASTRO-MW-001",
                        file_path=rel_path,
                        line_number=idx,
                        severity="MEDIUM",
                        confidence="HIGH",
                        owasp="A01:2025",
                        category="CWE-863: Incorrect Authorization",
                        title=(
                            "Loose Path-Prefix Match in Astro Middleware"
                        ),
                        description=(
                            "Using pathname.startsWith('/admin') without a "
                            "segment boundary check can misclassify sibling "
                            "routes or be confused by base-path stripping."
                        ),
                        code_snippet=line,
                        remediation=(
                            "Check exact path or trailing slash boundary "
                            "(`pathname === '/admin' || "
                            "pathname.startsWith('/admin/')`) AND re-verify "
                            "auth inside protected pages, APIs, and Actions."
                        ),
                    )
                )
    return findings
