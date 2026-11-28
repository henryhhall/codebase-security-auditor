"""Static security heuristic pre-scanner for modern web codebases.

Orchestrates modular, zero-dependency static security rules covering:
- Secrets & client-bundle exposure (with automatic redaction)
- Bot defense & server-side Turnstile/reCAPTCHA verification
- WordPress & PHP hardening ($wpdb, XSS, unserialize, LFI, REST, wp-config)
- Astro SSG/SSR/Actions/Middleware/Config security
- Full-stack JS/TS (Next.js, React, Node) & Python sinks + OWASP A01/A02/A10
- AI/Agentic, MCP/WebMCP, and invisible-Unicode rules-file backdoor detection
"""

import argparse
import fnmatch
import os
import sys
from typing import List, Optional, Set

# Ensure sibling modules resolve cleanly regardless of working directory
_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from models import (  # noqa: E402
    SEVERITY_RANK,
    Finding,
    format_cli_report,
    format_json_report,
    format_sarif_report,
)
from rules_agentic import (  # noqa: E402
    check_invisible_unicode,
    check_mcp_and_agentic_code,
)
from rules_astro import check_astro_file  # noqa: E402
from rules_forms import (  # noqa: E402
    check_captcha_server_verification,
    check_form_bot_defenses,
)
from rules_fullstack import (  # noqa: E402
    check_js_ts_file,
    check_python_file,
    check_security_headers_config,
)
from rules_secrets import (  # noqa: E402
    check_exposed_secrets,
    check_tracked_env_files,
)
from rules_wordpress import (  # noqa: E402
    check_php_file,
    check_wordpress_plugins,
)


# Directories skipped by default during traversal
IGNORED_DIRS: Set[str] = {
    ".git",
    ".next",
    ".nuxt",
    ".svelte-kit",
    ".vercel",
    ".netlify",
    "node_modules",
    "vendor",
    "dist",
    "build",
    "out",
    "__pycache__",
    ".venv",
    "venv",
    ".astro",
    ".cache",
    "coverage",
}

# Binary or lock extensions skipped to avoid noise and performance issues
SKIPPED_EXTENSIONS: Set[str] = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".ico",
    ".svg",
    ".pdf",
    ".zip",
    ".tar",
    ".gz",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".mp4",
    ".mp3",
    ".wav",
    ".exe",
    ".dll",
    ".so",
    ".dylib",
    ".pyc",
    ".pyo",
    ".lock",
    ".map",
    ".sqlite",
    ".db",
}

# Skip very large files (e.g., SQL dumps, vendored bundles) > 1 MB
MAX_FILE_BYTES = 1_048_576

_JS_TS_EXTS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts"}
_FORM_EXTS = {".html", ".htm", ".php", ".astro", ".jsx", ".tsx"}
_SECRET_SKIP_EXTS = {".md", ".rst", ".txt", ".lock"}
_LOCK_FILENAMES = {
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "composer.lock",
    "poetry.lock",
    "uv.lock",
}


class SecurityAuditor:
    """Core scanning engine orchestrating stack-aware static heuristics."""

    def __init__(
        self,
        root_dir: str,
        exclude_patterns: Optional[List[str]] = None,
    ) -> None:
        """Initialize auditor with target repository root and exclusions.

        Args:
            root_dir: Target repository root path to audit.
            exclude_patterns: Optional glob patterns to skip.
        """
        self.root_dir = os.path.abspath(root_dir)
        self.exclude_patterns = exclude_patterns or []
        self.findings: List[Finding] = []

    def audit_codebase(self) -> List[Finding]:
        """Traverse directory tree and execute stack-aware security rules.

        Returns:
            List of identified security findings.
        """
        self.findings = []
        is_wp = self._is_wordpress()
        is_astro = self._is_astro()

        # Repository-level checks
        self.findings.extend(check_tracked_env_files(self.root_dir))
        if is_wp:
            self.findings.extend(check_wordpress_plugins(self.root_dir))

        for dirpath, dirnames, filenames in os.walk(self.root_dir):
            dirnames[:] = [
                d
                for d in dirnames
                if d not in IGNORED_DIRS
                and not self._is_excluded(
                    os.path.relpath(os.path.join(dirpath, d), self.root_dir)
                )
            ]

            for filename in filenames:
                file_path = os.path.join(dirpath, filename)
                rel_path = os.path.relpath(file_path, self.root_dir)
                if self._should_skip_file(file_path, rel_path, filename):
                    continue
                self._audit_file(file_path, rel_path, is_wp, is_astro)

        return self.findings

    def _is_wordpress(self) -> bool:
        """Detect if the target repository is a WordPress project."""
        return os.path.exists(
            os.path.join(self.root_dir, "wp-config.php")
        ) or os.path.exists(os.path.join(self.root_dir, "wp-content"))

    def _is_astro(self) -> bool:
        """Detect if the target repository is an Astro project."""
        configs = [
            "astro.config.mjs",
            "astro.config.ts",
            "astro.config.js",
            "astro.config.mts",
        ]
        return any(
            os.path.exists(os.path.join(self.root_dir, cfg)) for cfg in configs
        )

    def _is_excluded(self, rel_path: str) -> bool:
        """Return True if rel_path matches any user-supplied --exclude glob."""
        norm = rel_path.replace("\\", "/")
        for pat in self.exclude_patterns:
            if fnmatch.fnmatch(norm, pat) or fnmatch.fnmatch(
                os.path.basename(norm), pat
            ):
                return True
        return False

    def _should_skip_file(
        self, full_path: str, rel_path: str, filename: str
    ) -> bool:
        """Filter out binaries, lockfiles, minified bundles, and huge files."""
        if self._is_excluded(rel_path):
            return True

        low_name = filename.lower()
        if low_name in _LOCK_FILENAMES:
            return True
        if ".min." in low_name:
            return True

        ext = os.path.splitext(low_name)[1]
        if ext in SKIPPED_EXTENSIONS:
            return True

        try:
            if os.path.getsize(full_path) > MAX_FILE_BYTES:
                return True
        except OSError:
            return True

        return False

    def _audit_file(
        self,
        full_path: str,
        rel_path: str,
        is_wp: bool,
        is_astro: bool,
    ) -> None:
        """Inspect a single file across applicable rule engines."""
        ext = os.path.splitext(full_path)[1].lower()
        basename = os.path.basename(full_path).lower()

        try:
            with open(full_path, "rb") as raw_file:
                sample = raw_file.read(4096)
                if b"\x00" in sample:
                    return  # Skip binary file
            with open(full_path, "r", encoding="utf-8", errors="ignore") as f:
                lines = f.readlines()
        except OSError:
            return

        content = "".join(lines)

        # 1. Universal: invisible Unicode / Rules-File Backdoor detection
        self.findings.extend(check_invisible_unicode(lines, rel_path))

        # 2. Universal: MCP configs, WebMCP tools, and LLM unsafe sinks
        self.findings.extend(
            check_mcp_and_agentic_code(lines, content, rel_path)
        )

        # 3. Universal: Secret & client-prefix exposure (includes JSON/YAML/env)
        if ext not in _SECRET_SKIP_EXTS or basename.startswith(".env"):
            self.findings.extend(check_exposed_secrets(lines, rel_path))

        # 4. Universal: Form bot defense & CAPTCHA siteverify verification
        if ext in _FORM_EXTS:
            self.findings.extend(check_form_bot_defenses(content, rel_path))
        if ext in _JS_TS_EXTS or ext in {".php", ".py", ".astro"}:
            self.findings.extend(
                check_captcha_server_verification(lines, content, rel_path)
            )

        # 5. Hosting / edge security header configs
        self.findings.extend(check_security_headers_config(content, rel_path))

        # 6. WordPress / PHP rules
        if ext == ".php" or (is_wp and basename == "wp-config.php"):
            self.findings.extend(check_php_file(lines, content, rel_path))

        # 7. Astro rules (gated by Astro project detection or .astro files)
        if is_astro or ext == ".astro" or basename.startswith("astro.config."):
            if ext in _JS_TS_EXTS or ext == ".astro":
                self.findings.extend(
                    check_astro_file(lines, content, rel_path, ext)
                )

        # 8. Full-stack JS/TS (Next.js, React, Node, Express, Hono) & Python
        if ext in _JS_TS_EXTS:
            self.findings.extend(check_js_ts_file(lines, content, rel_path))
        elif ext == ".py":
            self.findings.extend(check_python_file(lines, rel_path))


def _exceeds_threshold(findings: List[Finding], fail_on: Optional[str]) -> bool:
    """Return True if any finding meets or exceeds the --fail-on severity."""
    if not fail_on:
        return False
    min_rank = SEVERITY_RANK.get(fail_on.upper(), 4)
    return any(SEVERITY_RANK.get(f.severity, 0) >= min_rank for f in findings)


def build_arg_parser() -> argparse.ArgumentParser:
    """Construct the CLI argument parser."""
    parser = argparse.ArgumentParser(
        description=(
            "Zero-dependency static security heuristic pre-scanner "
            "(OWASP Top 10:2025, WordPress, Astro, JS/TS, Python, AI/MCP)."
        )
    )
    parser.add_argument(
        "--path",
        default=".",
        help="Root path of repository to audit (default: current directory).",
    )
    parser.add_argument(
        "--format",
        choices=["text", "json", "sarif"],
        default="text",
        help="Output format: text, json, or sarif (default: text).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Alias for --format json (backwards compatible).",
    )
    parser.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low"],
        default=None,
        help="Exit with code 1 if findings meet or exceed this severity.",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        help="Glob pattern to exclude (may be specified multiple times).",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """Command-line entry point for the static security pre-scanner."""
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    output_format = "json" if args.json else args.format
    auditor = SecurityAuditor(args.path, exclude_patterns=args.exclude)
    findings = auditor.audit_codebase()

    if output_format == "json":
        print(format_json_report(findings))
    elif output_format == "sarif":
        print(format_sarif_report(findings))
    else:
        print(format_cli_report(findings))

    return 1 if _exceeds_threshold(findings, args.fail_on) else 0


if __name__ == "__main__":
    sys.exit(main())
