"""Static security heuristic pre-scanner for web applications.

Scans repositories for common security deficiencies including:
- SQL injection in database abstractions ($wpdb unprepared queries)
- Missing bot mitigation (honeypot inputs, server-side token checks)
- Missing CSRF nonces and authorization checks in state-changing endpoints
- Unescaped output sinks susceptible to cross-site scripting (XSS)
- Unsanitized dynamic markup injection in Astro (set:html)
- Secret exposure and missing WordPress security plugins
"""

import argparse
import json
import os
import re
from typing import Any, Dict, List


# Common directories to skip during scanning
IGNORED_DIRS = {
    ".git",
    ".next",
    "node_modules",
    "vendor",
    "dist",
    "build",
    "__pycache__",
    ".astro",
    ".cache",
}

# Known WordPress security and anti-spam plugins
KNOWN_SECURITY_PLUGINS = {
    "wordfence": "Wordfence Security",
    "better-wp-security": "Solid Security (formerly iThemes)",
    "limit-login-attempts-reloaded": "Limit Login Attempts Reloaded",
    "wp-armour": "WP Armour - Honeypot Anti Spam",
    "cleantalk-spam-protect": "CleanTalk Spam Protect",
    "akismet": "Akismet Anti-Spam",
    "all-in-one-wp-security-and-firewall": "All In One WP Security",
    "sucuri-scanner": "Sucuri Security",
}


class Finding:
    """Represents an individual security finding identified by the scanner."""

    def __init__(
        self,
        file_path: str,
        line_number: int,
        severity: str,
        category: str,
        title: str,
        description: str,
        code_snippet: str,
        remediation: str,
    ) -> None:
        """Initialize finding attributes.

        Args:
            file_path: Relative or absolute path to the audited file.
            line_number: 1-indexed line number where finding was located.
            severity: Finding severity (CRITICAL, HIGH, MEDIUM, LOW, INFO).
            category: Vulnerability category or CWE tag.
            title: Short descriptive headline of the deficiency.
            description: Explanation of the risk mechanism.
            code_snippet: Relevant source line extracted from file.
            remediation: Recommended defensive code fix.
        """
        self.file_path = file_path
        self.line_number = line_number
        self.severity = severity
        self.category = category
        self.title = title
        self.description = description
        self.code_snippet = code_snippet.strip()
        self.remediation = remediation

    def to_dict(self) -> Dict[str, Any]:
        """Convert finding into a serializable dictionary."""
        return {
            "file_path": self.file_path,
            "line_number": self.line_number,
            "severity": self.severity,
            "category": self.category,
            "title": self.title,
            "description": self.description,
            "code_snippet": self.code_snippet,
            "remediation": self.remediation,
        }


class SecurityAuditor:
    """Core scanning engine executing static heuristic checks."""

    def __init__(self, root_dir: str) -> None:
        """Initialize auditor with root directory.

        Args:
            root_dir: Target repository root path to audit.
        """
        self.root_dir = os.path.abspath(root_dir)
        self.findings: List[Finding] = []

    def audit_codebase(self) -> List[Finding]:
        """Traverse directory tree and execute framework-specific rules.

        Returns:
            List of identified security findings.
        """
        is_wp = self._is_wordpress()
        is_astro = self._is_astro()

        if is_wp:
            self._check_wordpress_plugins()

        for dirpath, dirnames, filenames in os.walk(self.root_dir):
            # Prune ignored directories in-place
            dirnames[:] = [d for d in dirnames if d not in IGNORED_DIRS]

            for filename in filenames:
                file_path = os.path.join(dirpath, filename)
                rel_path = os.path.relpath(file_path, self.root_dir)
                self._audit_file(file_path, rel_path, is_wp, is_astro)

        return self.findings

    def _is_wordpress(self) -> bool:
        """Detect if the project is a WordPress installation."""
        return os.path.exists(
            os.path.join(self.root_dir, "wp-config.php")
        ) or os.path.exists(os.path.join(self.root_dir, "wp-content"))

    def _is_astro(self) -> bool:
        """Detect if the project is an Astro application."""
        configs = ["astro.config.mjs", "astro.config.ts", "astro.config.js"]
        return any(
            os.path.exists(os.path.join(self.root_dir, c)) for c in configs
        )

    def _check_wordpress_plugins(self) -> None:
        """Check for presence of security and anti-spam plugins."""
        plugins_dir = os.path.join(self.root_dir, "wp-content", "plugins")
        if not os.path.exists(plugins_dir):
            return

        active_security: List[str] = []
        try:
            installed = os.listdir(plugins_dir)
            for item in installed:
                for slug, name in KNOWN_SECURITY_PLUGINS.items():
                    if slug in item.lower():
                        active_security.append(name)
        except OSError:
            return

        if not active_security:
            self.findings.append(
                Finding(
                    file_path="wp-content/plugins",
                    line_number=1,
                    severity="HIGH",
                    category="Bot Defense / Infrastructure",
                    title="Missing Dedicated WordPress Security Plugin",
                    description=(
                        "No recognized security or anti-spam plugin "
                        "(Wordfence, Solid Security, WP Armour, CleanTalk, "
                        "or Akismet) was detected in wp-content/plugins."
                    ),
                    code_snippet="wp-content/plugins/",
                    remediation=(
                        "Install and activate WP Armour for zero-CAPTCHA "
                        "honeypot protection, plus Wordfence or Solid "
                        "Security for login brute-force rate-limiting."
                    ),
                )
            )

    def _audit_file(
        self,
        full_path: str,
        rel_path: str,
        is_wp: bool,
        is_astro: bool,
    ) -> None:
        """Inspect a single file against security heuristics.

        Args:
            full_path: Absolute path to the file.
            rel_path: Relative path for reporting.
            is_wp: True if WordPress environment detected.
            is_astro: True if Astro environment detected.
        """
        ext = os.path.splitext(full_path)[1].lower()

        try:
            with open(full_path, "r", encoding="utf-8", errors="ignore") as f:
                lines = f.readlines()
        except OSError:
            return

        content = "".join(lines)

        # Form bot mitigation check (applies to HTML/PHP/Astro/TSX/JSX)
        if ext in {".html", ".php", ".astro", ".jsx", ".tsx"}:
            self._check_form_bot_defenses(content, rel_path)

        # PHP & WordPress specific audits
        if ext == ".php":
            self._check_php_sqli(lines, rel_path)
            self._check_php_xss(lines, rel_path)
            self._check_wordpress_hooks(lines, rel_path)

        # Astro & SSR specific audits
        if ext in {".astro", ".ts", ".js", ".mjs"}:
            self._check_astro_rules(lines, content, rel_path)

        # Generic secret detection
        if ext not in {".md", ".json", ".lock"}:
            self._check_exposed_secrets(lines, rel_path)

    def _check_form_bot_defenses(
        self, content: str, rel_path: str
    ) -> None:
        """Identify forms missing honeypots or CAPTCHA mitigation.

        Args:
            content: Entire file string content.
            rel_path: Relative path of the audited file.
        """
        form_matches = re.finditer(
            r"<form\b[^>]*>(.*?)</form>", content, re.DOTALL | re.IGNORECASE
        )

        for match in form_matches:
            form_body = match.group(1)

            # Skip simple search-only forms
            if 'name="s"' in form_body and 'type="search"' in form_body:
                continue

            # Check for honeypot indicators
            has_honeypot = bool(
                re.search(
                    r'(honeypot|b_website|hp_|field_decoy|tabindex="-1")',
                    form_body,
                    re.IGNORECASE,
                )
            )

            # Check for CAPTCHA indicators
            has_captcha = bool(
                re.search(
                    r'(g-recaptcha|cf-turnstile|recaptcha|hcaptcha)',
                    form_body,
                    re.IGNORECASE,
                )
            )

            if not has_honeypot and not has_captcha:
                line_no = content[: match.start()].count("\n") + 1
                self.findings.append(
                    Finding(
                        file_path=rel_path,
                        line_number=line_no,
                        severity="MEDIUM",
                        category="Bot Defense / Form Spam",
                        title="Form Lacks Bot Defense Mechanisms",
                        description=(
                            "HTML form detected without visible bot "
                            "mitigation (missing invisible decoy honeypot, "
                            "Google reCAPTCHA, or Cloudflare Turnstile)."
                        ),
                        code_snippet=match.group(0)[:120] + "...",
                        remediation=(
                            "Add an off-screen honeypot input field with "
                            "tabindex='-1' and verify on the server that it "
                            "remains empty upon submission."
                        ),
                    )
                )

    def _check_php_sqli(
        self, lines: List[str], rel_path: str
    ) -> None:
        """Check for raw, unprepared SQL queries in PHP ($wpdb).

        Args:
            lines: List of line strings from file.
            rel_path: Relative path of the file.
        """
        raw_query_re = re.compile(
            r"\$wpdb->(query|get_results|get_row|get_var|get_col)"
            r"\s*\(\s*[\"']",
            re.IGNORECASE,
        )
        concat_re = re.compile(
            r"(\.\s*\$|\$wpdb->prefix\s*\.\s*\$|"
            r"\"SELECT.*\$|\"UPDATE.*\$)"
        )

        for idx, line in enumerate(lines, start=1):
            if "$wpdb" in line and raw_query_re.search(line):
                if "prepare(" not in line:
                    if concat_re.search(line) or "{" in line:
                        self.findings.append(
                            Finding(
                                file_path=rel_path,
                                line_number=idx,
                                severity="CRITICAL",
                                category="CWE-89: SQL Injection",
                                title="Unprepared $wpdb SQL Query Detected",
                                description=(
                                    "Direct database query executed without "
                                    "$wpdb->prepare(). Dynamic variables in "
                                    "queries allow attackers to alter SQL."
                                ),
                                code_snippet=line,
                                remediation=(
                                    "Wrap query in $wpdb->prepare('... %d ...'"
                                    ", $val) using %d, %s, or %f placeholders."
                                ),
                            )
                        )

    def _check_php_xss(
        self, lines: List[str], rel_path: str
    ) -> None:
        """Check for unescaped output from untrusted PHP superglobals.

        Args:
            lines: List of line strings from file.
            rel_path: Relative path of the file.
        """
        echo_sink_re = re.compile(
            r"(echo|print|\<\?\=)\s*(\$_GET|\$_POST|\$_REQUEST|\$_COOKIE)",
            re.IGNORECASE,
        )
        esc_func_re = re.compile(
            r"esc_(html|attr|url|textarea)|wp_kses"
        )

        for idx, line in enumerate(lines, start=1):
            if echo_sink_re.search(line):
                if not esc_func_re.search(line):
                    self.findings.append(
                        Finding(
                            file_path=rel_path,
                            line_number=idx,
                            severity="HIGH",
                            category="CWE-79: Cross-Site Scripting (XSS)",
                            title="Unescaped Superglobal Output in Code",
                            description=(
                                "Untrusted input from $_GET/$_POST echoed "
                                "directly into the HTML response without "
                                "escaping."
                            ),
                            code_snippet=line,
                            remediation=(
                                "Wrap dynamic output using esc_html(), "
                                "esc_attr(), or esc_url()."
                            ),
                        )
                    )

    def _check_wordpress_hooks(
        self, lines: List[str], rel_path: str
    ) -> None:
        """Flag hooks missing nonces or authorization checks.

        Args:
            lines: List of line strings from file.
            rel_path: Relative path of the file.
        """
        hook_re = re.compile(
            r"add_action\s*\(\s*['\"](wp_ajax_|admin_post_)", re.IGNORECASE
        )

        for idx, line in enumerate(lines, start=1):
            if hook_re.search(line):
                self.findings.append(
                    Finding(
                        file_path=rel_path,
                        line_number=idx,
                        severity="LOW",
                        category="CWE-352: CSRF / Access Control",
                        title="State-Changing Action Hook Requires Nonce",
                        description=(
                            "Action hook identified. Verify that the target "
                            "callback invokes check_ajax_referer(), "
                            "check_admin_referer(), or current_user_can()."
                        ),
                        code_snippet=line,
                        remediation=(
                            "Ensure the hooked handler validates nonces "
                            "and verifies current_user_can('capability')."
                        ),
                    )
                )

    def _check_astro_rules(
        self,
        lines: List[str],
        content: str,
        rel_path: str,
    ) -> None:
        """Audit Astro templates and server API routes.

        Args:
            lines: List of line strings from file.
            content: Entire file string.
            rel_path: Relative path of the file.
        """
        for idx, line in enumerate(lines, start=1):
            if "set:html=" in line:
                if not re.search(r"(sanitize|DOMPurify|escape)", line, re.I):
                    self.findings.append(
                        Finding(
                            file_path=rel_path,
                            line_number=idx,
                            severity="HIGH",
                            category="CWE-79: Cross-Site Scripting (XSS)",
                            title="Unsanitized HTML Injection (set:html)",
                            description=(
                                "Astro set:html directive injects raw markup. "
                                "If fed with untrusted user or CMS input "
                                "without sanitization, it leads to XSS."
                            ),
                            code_snippet=line,
                            remediation=(
                                "Sanitize dynamic markup using sanitize-html "
                                "or DOMPurify prior to passing to set:html."
                            ),
                        )
                    )

        if "src/pages/api" in rel_path.replace("\\", "/"):
            if "export const POST" in content or "export const ALL" in content:
                has_hp = "hp_" in content or "honeypot" in content
                has_captcha = (
                    "siteverify" in content
                    or "turnstile" in content.lower()
                    or "recaptcha" in content.lower()
                )
                if not has_hp and not has_captcha:
                    self.findings.append(
                        Finding(
                            file_path=rel_path,
                            line_number=1,
                            severity="MEDIUM",
                            category="Bot Defense / API Abuse",
                            title="Astro API Endpoint Lacks Bot Mitigation",
                            description=(
                                "POST handler in src/pages/api/ lacks decoy "
                                "honeypot verification or server-side "
                                "reCAPTCHA/Turnstile validation."
                            ),
                            code_snippet=lines[0] if lines else "",
                            remediation=(
                                "Add server-side validation checking a decoy "
                                "honeypot field or verifying Turnstile token."
                            ),
                        )
                    )

    def _check_exposed_secrets(
        self, lines: List[str], rel_path: str
    ) -> None:
        """Scan for hardcoded API keys and secrets.

        Args:
            lines: List of line strings from file.
            rel_path: Relative path of the file.
        """
        pattern_key = re.compile(
            r"""(?:api_key|apikey|secret_key|private_key)\s*=\s*"""
            r"""['"][A-Za-z0-9_\-]{20,}['"]""",
            re.I,
        )
        pattern_public = re.compile(
            r"""PUBLIC_[A-Z0-9_]*(?:SECRET|PRIVATE|KEY|PASSWORD|TOKEN)""",
            re.I,
        )

        secret_patterns = [
            (pattern_key, "Hardcoded API or Private Key Detected"),
            (pattern_public, "Secret Exposed with PUBLIC_ Prefix"),
        ]

        for idx, line in enumerate(lines, start=1):
            for pattern, title in secret_patterns:
                if pattern.search(line):
                    self.findings.append(
                        Finding(
                            file_path=rel_path,
                            line_number=idx,
                            severity="HIGH",
                            category="CWE-798: Hardcoded Credentials",
                            title=title,
                            description=(
                                "Potential secret or private credential "
                                "committed directly to source code."
                            ),
                            code_snippet=line,
                            remediation=(
                                "Store credentials in private environment "
                                "variables (.env) and never expose in code."
                            ),
                        )
                    )


def print_cli_report(findings: List[Finding]) -> None:
    """Format and print findings to the terminal with severity grouping.

    Args:
        findings: List of identified findings.
    """
    separator = "=" * 78
    sub_sep = "-" * 78

    print(separator)
    print(" CODEBASE SECURITY AUDITOR - STATIC PRE-SCAN HEURISTICS REPORT")
    print(separator)

    if not findings:
        print("\n[OK] No immediate static security heuristics flagged.")
        print(separator)
        return

    severity_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    grouped: Dict[str, List[Finding]] = {s: [] for s in severity_order}

    for f in findings:
        grouped.get(f.severity, grouped["INFO"]).append(f)

    for sev in severity_order:
        items = grouped[sev]
        if not items:
            continue

        print(f"\n>>> {sev} FINDINGS ({len(items)})")
        print(sub_sep)

        for item in items:
            print(f"[{item.severity}] {item.title}")
            print(f"  Location:    {item.file_path}:{item.line_number}")
            print(f"  Category:    {item.category}")
            print(f"  Mechanism:   {item.description}")
            if item.code_snippet:
                print(f"  Code:        {item.code_snippet[:80]}")
            print(f"  Remediation: {item.remediation}")
            print()

    print(separator)
    print(
        f"TOTAL FINDINGS: {len(findings)} "
        f"(Critical: {len(grouped['CRITICAL'])}, "
        f"High: {len(grouped['HIGH'])}, "
        f"Medium: {len(grouped['MEDIUM'])}, "
        f"Low: {len(grouped['LOW'])})"
    )
    print(separator)


def main() -> None:
    """Command-line entry point for running security heuristics scanner."""
    parser = argparse.ArgumentParser(
        description="Static security heuristic pre-scanner."
    )
    parser.add_argument(
        "--path",
        default=".",
        help="Root path of repository to audit (default: current directory).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output findings formatted as JSON.",
    )

    args = parser.parse_args()

    auditor = SecurityAuditor(args.path)
    findings = auditor.audit_codebase()

    if args.json:
        print(json.dumps([f.to_dict() for f in findings], indent=2))
    else:
        print_cli_report(findings)


if __name__ == "__main__":
    main()
