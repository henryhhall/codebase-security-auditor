"""WordPress and PHP security heuristics.

Covers:
- Single- and multi-line unprepared $wpdb SQL injection (with %i guidance)
- Reflected/stored XSS via unescaped superglobals and wp_die()
- PHP Object Injection via unsafe unserialize()
- Local File Inclusion (LFI) via tainted include/require
- Dangerous execution and obfuscated malware/backdoor sinks
- Context-aware wp_ajax / wp_ajax_nopriv / admin_post / REST authorization
- wp-config.php hardening and security plugin presence
"""

import os
import re
from typing import List

from models import Finding, is_line_suppressed


KNOWN_SECURITY_PLUGINS = {
    "wordfence": "Wordfence Security",
    "better-wp-security": "Solid Security (formerly iThemes)",
    "patchstack": "Patchstack Security",
    "limit-login-attempts-reloaded": "Limit Login Attempts Reloaded",
    "wp-armour": "WP Armour - Honeypot Anti Spam",
    "cleantalk-spam-protect": "CleanTalk Spam Protect",
    "akismet": "Akismet Anti-Spam",
    "all-in-one-wp-security-and-firewall": "All In One WP Security",
    "sucuri-scanner": "Sucuri Security",
    "cloudflare-turnstile": "Simple Cloudflare Turnstile",
}

_WPDB_CALL_RE = re.compile(
    r"\$wpdb->(query|get_results|get_row|get_var|get_col)\s*\(",
    re.IGNORECASE,
)
_SQL_DYNAMIC_RE = re.compile(
    r"(?:\.\s*\$|\{\s*\$|\"[^\"]*(?:SELECT|INSERT|UPDATE|DELETE)[^\"]*\$"
    r"|sprintf\s*\()",
    re.IGNORECASE,
)
_ECHO_SUPERGLOBAL_RE = re.compile(
    r"(?:echo|print|\<\?\=|wp_die)\s*\(?\s*"
    r"(\$_GET|\$_POST|\$_REQUEST|\$_COOKIE|\$_SERVER\s*\[\s*['\"]"
    r"(?:REQUEST_URI|PHP_SELF|HTTP_))",
    re.IGNORECASE,
)
_WP_ESC_RE = re.compile(
    r"(?:esc_html|esc_attr|esc_url|esc_textarea|esc_js|wp_kses|absint|intval)",
    re.IGNORECASE,
)
_UNSERIALIZE_RE = re.compile(r"\bunserialize\s*\(([^)]*)\)", re.IGNORECASE)
_LFI_RE = re.compile(
    r"\b(?:include|include_once|require|require_once)\s*\(?[^\n;]*"
    r"(?:\$_GET|\$_POST|\$_REQUEST|\$_COOKIE)",
    re.IGNORECASE,
)
_DANGEROUS_PHP_EXEC_RE = re.compile(
    r"\b(?:eval|assert|shell_exec|passthru|system|proc_open|popen)\s*\(",
    re.IGNORECASE,
)
_OBFUSCATED_EXEC_RE = re.compile(
    r"\b(?:eval|assert)\s*\(\s*(?:base64_decode|gzinflate|str_rot13|"
    r"gzuncompress)\s*\(",
    re.IGNORECASE,
)
_NOPRIV_HOOK_RE = re.compile(
    r"add_action\s*\(\s*['\"]wp_ajax_nopriv_([^'\"]+)['\"]", re.IGNORECASE
)
_PRIV_HOOK_RE = re.compile(
    r"add_action\s*\(\s*['\"](?:wp_ajax_|admin_post_)([^'\"]+)['\"]",
    re.IGNORECASE,
)
_REST_ROUTE_RE = re.compile(r"register_rest_route\s*\(", re.IGNORECASE)


def check_wordpress_plugins(root_dir: str) -> List[Finding]:
    """Check wp-content/plugins and mu-plugins for security plugins."""
    findings: List[Finding] = []
    plugin_dirs = [
        os.path.join(root_dir, "wp-content", "plugins"),
        os.path.join(root_dir, "wp-content", "mu-plugins"),
    ]
    existing_dirs = [d for d in plugin_dirs if os.path.isdir(d)]
    if not existing_dirs:
        return findings

    found_plugins: List[str] = []
    for pdir in existing_dirs:
        try:
            for item in os.listdir(pdir):
                low = item.lower()
                for slug, name in KNOWN_SECURITY_PLUGINS.items():
                    if slug in low:
                        found_plugins.append(name)
        except OSError:
            continue

    if not found_plugins:
        findings.append(
            Finding(
                rule_id="WP-PLUG-001",
                file_path="wp-content/plugins",
                line_number=1,
                severity="HIGH",
                confidence="MEDIUM",
                owasp="A02:2025",
                category="Bot Defense / Infrastructure",
                title="Missing Dedicated WordPress Security or Anti-Bot Plugin",
                description=(
                    "No recognized WordPress WAF, virtual-patching, or "
                    "anti-spam plugin (Wordfence, Patchstack, Solid Security, "
                    "WP Armour, CleanTalk, Turnstile, or Akismet) was "
                    "detected."
                ),
                code_snippet="wp-content/plugins/",
                remediation=(
                    "Deploy an application-layer WAF / virtual-patching tool "
                    "(Wordfence, Patchstack, or Solid Security) plus bot "
                    "protection (Turnstile or WP Armour) to cover the ~5-hour "
                    "plugin exploitation window."
                ),
            )
        )

    return findings


def check_wp_config(lines: List[str], rel_path: str) -> List[Finding]:
    """Audit wp-config.php for insecure production settings."""
    findings: List[Finding] = []
    content = "".join(lines)

    for idx, line in enumerate(lines, start=1):
        if is_line_suppressed(line, "WP-CFG"):
            continue

        if re.search(
            r"define\s*\(\s*['\"]WP_DEBUG['\"]\s*,\s*true\s*\)",
            line,
            re.IGNORECASE,
        ):
            findings.append(
                Finding(
                    rule_id="WP-CFG-001",
                    file_path=rel_path,
                    line_number=idx,
                    severity="MEDIUM",
                    confidence="HIGH",
                    owasp="A02:2025",
                    category="CWE-215: Insertion of Sensitive Info into Debug Code",
                    title="WP_DEBUG Enabled in wp-config.php",
                    description=(
                        "WP_DEBUG is set to true, risking disclosure of PHP "
                        "stack traces, file paths, and SQL errors to visitors."
                    ),
                    code_snippet=line,
                    remediation=(
                        "Set WP_DEBUG to false in production, or pair with "
                        "WP_DEBUG_DISPLAY=false and WP_DEBUG_LOG=true."
                    ),
                )
            )

        if "put your unique phrase here" in line.lower():
            findings.append(
                Finding(
                    rule_id="WP-CFG-002",
                    file_path=rel_path,
                    line_number=idx,
                    severity="CRITICAL",
                    confidence="HIGH",
                    owasp="A04:2025",
                    category="CWE-798: Default Cryptographic Salt",
                    title="Default Placeholder Security Salt in wp-config.php",
                    description=(
                        "WordPress authentication keys/salts still use the "
                        "default placeholder string, weakening session cookie "
                        "and nonce cryptography."
                    ),
                    code_snippet=line,
                    remediation=(
                        "Generate cryptographically random keys via "
                        "https://api.wordpress.org/secret-key/1.1/salt/."
                    ),
                )
            )

    if "DISALLOW_FILE_EDIT" not in content:
        findings.append(
            Finding(
                rule_id="WP-CFG-003",
                file_path=rel_path,
                line_number=1,
                severity="LOW",
                confidence="HIGH",
                owasp="A02:2025",
                category="CWE-250: Execution with Unnecessary Privileges",
                title="Theme/Plugin File Editor Not Disabled in wp-config.php",
                description=(
                    "DISALLOW_FILE_EDIT is not defined. If an admin account "
                    "is compromised, attackers can inject PHP directly via "
                    "the wp-admin editor."
                ),
                code_snippet="wp-config.php",
                remediation=(
                    "Add `define('DISALLOW_FILE_EDIT', true);` to "
                    "wp-config.php."
                ),
            )
        )

    return findings


def check_php_file(
    lines: List[str], content: str, rel_path: str
) -> List[Finding]:
    """Run all PHP and WordPress security checks against a .php file.

    Args:
        lines: Source file lines.
        content: Complete file text.
        rel_path: Repository-relative path.

    Returns:
        List of WordPress/PHP security findings.
    """
    findings: List[Finding] = []

    if os.path.basename(rel_path).lower() == "wp-config.php":
        findings.extend(check_wp_config(lines, rel_path))

    findings.extend(_check_wpdb_sqli(lines, rel_path))
    findings.extend(_check_php_xss(lines, rel_path))
    findings.extend(_check_php_object_injection_and_lfi(lines, rel_path))
    findings.extend(_check_wordpress_auth_hooks(lines, content, rel_path))

    return findings


def _check_wpdb_sqli(lines: List[str], rel_path: str) -> List[Finding]:
    """Detect single- and multi-line unprepared $wpdb queries."""
    findings: List[Finding] = []
    total = len(lines)

    for idx, line in enumerate(lines, start=1):
        if "$wpdb" not in line or not _WPDB_CALL_RE.search(line):
            continue
        if is_line_suppressed(line, "WP-SQLI-001"):
            continue

        # Inspect current PHP statement up to its terminating semicolon
        raw_window = "".join(lines[idx - 1 : min(total, idx + 8)])
        statement = raw_window.split(";", 1)[0]
        if "prepare(" in statement:
            continue

        # Flag dynamic concatenation, interpolation, or variable-only query
        is_dynamic = bool(_SQL_DYNAMIC_RE.search(statement))
        is_var_query = bool(
            re.search(
                r"\$wpdb->(?:query|get_results|get_row|get_var|get_col)"
                r"\s*\(\s*\$[a-zA-Z_]",
                line,
                re.IGNORECASE,
            )
        )

        if is_dynamic or is_var_query:
            findings.append(
                Finding(
                    rule_id="WP-SQLI-001",
                    file_path=rel_path,
                    line_number=idx,
                    severity="CRITICAL" if is_dynamic else "HIGH",
                    confidence="HIGH" if is_dynamic else "MEDIUM",
                    owasp="A05:2025",
                    category="CWE-89: SQL Injection",
                    title="Unprepared $wpdb SQL Query Detected",
                    description=(
                        "Database query executed via $wpdb without "
                        "$wpdb->prepare(). Dynamic variables or unverified "
                        "SQL strings allow SQL injection."
                    ),
                    code_snippet=line,
                    remediation=(
                        "Wrap queries in $wpdb->prepare() using %d, %f, %s "
                        "for values and %i (WordPress 6.2+) plus an explicit "
                        "allowlist for table/column identifiers."
                    ),
                )
            )

    return findings


def _check_php_xss(lines: List[str], rel_path: str) -> List[Finding]:
    """Detect direct output of untrusted PHP superglobals."""
    findings: List[Finding] = []
    for idx, line in enumerate(lines, start=1):
        if _ECHO_SUPERGLOBAL_RE.search(line) and not _WP_ESC_RE.search(line):
            if is_line_suppressed(line, "WP-XSS-001"):
                continue
            findings.append(
                Finding(
                    rule_id="WP-XSS-001",
                    file_path=rel_path,
                    line_number=idx,
                    severity="HIGH",
                    confidence="HIGH",
                    owasp="A05:2025",
                    category="CWE-79: Cross-Site Scripting (XSS)",
                    title="Unescaped Superglobal Output in PHP",
                    description=(
                        "Untrusted HTTP input ($_GET/$_POST/$_REQUEST/"
                        "$_COOKIE/$_SERVER) written directly to response "
                        "without context-appropriate escaping."
                    ),
                    code_snippet=line,
                    remediation=(
                        "Escape output using esc_html(), esc_attr(), "
                        "esc_url(), or wp_kses_post() at the point of output."
                    ),
                )
            )
    return findings


def _check_php_object_injection_and_lfi(
    lines: List[str], rel_path: str
) -> List[Finding]:
    """Detect unsafe unserialize(), LFI, and dangerous execution sinks."""
    findings: List[Finding] = []

    for idx, line in enumerate(lines, start=1):
        # PHP Object Injection: unserialize() without allowed_classes
        unser = _UNSERIALIZE_RE.search(line)
        if unser and "allowed_classes" not in unser.group(1):
            if not is_line_suppressed(line, "WP-POI-001"):
                findings.append(
                    Finding(
                        rule_id="WP-POI-001",
                        file_path=rel_path,
                        line_number=idx,
                        severity="CRITICAL",
                        confidence="HIGH",
                        owasp="A08:2025",
                        category="CWE-502: Deserialization of Untrusted Data",
                        title="Unsafe PHP unserialize() Without allowed_classes",
                        description=(
                            "Calling unserialize() without restricting "
                            "allowed_classes enables PHP Object Injection "
                            "gadget chains leading to LFI or RCE."
                        ),
                        code_snippet=line,
                        remediation=(
                            "Replace with json_decode(), or explicitly pass "
                            "['allowed_classes' => false] to unserialize()."
                        ),
                    )
                )

        # Local File Inclusion via superglobals
        if _LFI_RE.search(line) and not is_line_suppressed(line, "WP-LFI-001"):
            findings.append(
                Finding(
                    rule_id="WP-LFI-001",
                    file_path=rel_path,
                    line_number=idx,
                    severity="CRITICAL",
                    confidence="HIGH",
                    owasp="A01:2025",
                    category="CWE-98: Local File Inclusion / Path Traversal",
                    title="Tainted File Inclusion (LFI) in PHP",
                    description=(
                        "User-controlled request input reaches an include/"
                        "require statement, enabling arbitrary file read or "
                        "code execution."
                    ),
                    code_snippet=line,
                    remediation=(
                        "Map user input against a strict allowlist of static "
                        "template paths; never pass raw request values into "
                        "include/require."
                    ),
                )
            )

        # Obfuscated backdoor pattern or dangerous command execution
        if _OBFUSCATED_EXEC_RE.search(line):
            if not is_line_suppressed(line, "WP-RCE-001"):
                findings.append(
                    Finding(
                        rule_id="WP-RCE-001",
                        file_path=rel_path,
                        line_number=idx,
                        severity="CRITICAL",
                        confidence="HIGH",
                        owasp="A05:2025",
                        category="CWE-94: Code Injection / Malware Backdoor",
                        title="Obfuscated Code Execution (eval/base64)",
                        description=(
                            "Obfuscated dynamic code execution detected "
                            "(eval/assert with base64/gzinflate/rot13)—a "
                            "primary signature of injected plugin backdoors."
                        ),
                        code_snippet=line,
                        remediation=(
                            "Inspect immediately for compromise, remove "
                            "obfuscated code, and verify plugin integrity."
                        ),
                    )
                )
        elif _DANGEROUS_PHP_EXEC_RE.search(line):
            if not is_line_suppressed(line, "WP-RCE-002"):
                findings.append(
                    Finding(
                        rule_id="WP-RCE-002",
                        file_path=rel_path,
                        line_number=idx,
                        severity="HIGH",
                        confidence="MEDIUM",
                        owasp="A05:2025",
                        category="CWE-78: OS Command / Code Injection",
                        title="Dangerous PHP Execution Sink Detected",
                        description=(
                            "Dynamic execution or shell command function "
                            "(eval/exec/shell_exec/system/passthru) detected."
                        ),
                        code_snippet=line,
                        remediation=(
                            "Eliminate shell/eval execution; if unavoidable, "
                            "strictly allowlist commands and escape arguments "
                            "with escapeshellarg()."
                        ),
                    )
                )

    return findings


def _check_wordpress_auth_hooks(
    lines: List[str], content: str, rel_path: str
) -> List[Finding]:
    """Audit AJAX, admin_post, and REST endpoints for missing auth/nonces."""
    findings: List[Finding] = []

    has_nonce = bool(
        re.search(
            r"(?:check_ajax_referer|check_admin_referer|wp_verify_nonce)",
            content,
        )
    )
    has_cap = "current_user_can" in content
    has_bot_check = bool(
        re.search(r"(?:siteverify|turnstile|recaptcha|hp_|honeypot)", content, re.I)
    )

    for idx, line in enumerate(lines, start=1):
        # Unauthenticated AJAX handler
        if _NOPRIV_HOOK_RE.search(line):
            if not has_nonce and not has_bot_check:
                if not is_line_suppressed(line, "WP-AUTH-001"):
                    findings.append(
                        Finding(
                            rule_id="WP-AUTH-001",
                            file_path=rel_path,
                            line_number=idx,
                            severity="HIGH",
                            confidence="MEDIUM",
                            owasp="A01:2025",
                            category="CWE-306: Missing Auth / Unauthenticated AJAX",
                            title=(
                                "Unauthenticated wp_ajax_nopriv Hook Without "
                                "Nonce or Bot Defense"
                            ),
                            description=(
                                "Publicly accessible wp_ajax_nopriv_* endpoint "
                                "detected in a file with no nonce verification "
                                "or bot/rate-limit check."
                            ),
                            code_snippet=line,
                            remediation=(
                                "Remove wp_ajax_nopriv_* if admin-only; "
                                "otherwise enforce check_ajax_referer(), "
                                "strict input validation, and Turnstile/rate "
                                "limiting."
                            ),
                        )
                    )
        elif _PRIV_HOOK_RE.search(line):
            # Only flag if file lacks either nonce or capability check
            if not has_nonce or not has_cap:
                if not is_line_suppressed(line, "WP-AUTH-002"):
                    missing = []
                    if not has_nonce:
                        missing.append("nonce verification")
                    if not has_cap:
                        missing.append("current_user_can() capability check")
                    findings.append(
                        Finding(
                            rule_id="WP-AUTH-002",
                            file_path=rel_path,
                            line_number=idx,
                            severity="MEDIUM",
                            confidence="MEDIUM",
                            owasp="A01:2025",
                            category="CWE-352 / CWE-862: CSRF & Access Control",
                            title=(
                                "WordPress Action Hook Missing "
                                f"{' and '.join(missing)}"
                            ),
                            description=(
                                "State-changing wp_ajax_ or admin_post_ hook "
                                f"found in a file missing {' and '.join(missing)}."
                            ),
                            code_snippet=line,
                            remediation=(
                                "Enforce both check_ajax_referer()/"
                                "check_admin_referer() and "
                                "current_user_can('capability') inside the "
                                "callback."
                            ),
                        )
                    )

        # REST API registration audit
        if _REST_ROUTE_RE.search(line):
            if is_line_suppressed(line, "WP-REST-001"):
                continue
            window = "".join(lines[idx - 1 : min(len(lines), idx + 12)])
            is_mutating = bool(
                re.search(
                    r"(?:POST|PUT|PATCH|DELETE|CREATABLE|EDITABLE|DELETABLE)",
                    window,
                    re.IGNORECASE,
                )
            )
            missing_perm = "permission_callback" not in window
            public_perm = "__return_true" in window

            if missing_perm or (is_mutating and public_perm):
                findings.append(
                    Finding(
                        rule_id="WP-REST-001",
                        file_path=rel_path,
                        line_number=idx,
                        severity="HIGH",
                        confidence="HIGH",
                        owasp="A01:2025",
                        category="CWE-862: Missing Authorization",
                        title=(
                            "WordPress REST Endpoint Missing Strict "
                            "permission_callback"
                        ),
                        description=(
                            "register_rest_route() either omits "
                            "permission_callback or uses '__return_true' on a "
                            "state-changing endpoint."
                        ),
                        code_snippet=line,
                        remediation=(
                            "Supply a permission_callback verifying "
                            "current_user_can() or authenticated ownership."
                        ),
                    )
                )

    return findings
