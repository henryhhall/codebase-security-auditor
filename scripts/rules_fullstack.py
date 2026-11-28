"""Full-stack JavaScript/TypeScript (Next.js, React, Node) and Python rules.

Covers OWASP Top 10:2025 static sinks across modern web codebases:
- A01:2025 SSRF (user-controlled fetch/axios/requests URLs), Next.js
  middleware-only auth reminders
- A02:2025 Misconfiguration (CORS wildcard + credentials, insecure cookies,
  Python debug=True, missing security headers in edge/host configs)
- A05:2025 Injection (ORM raw SQL: Drizzle sql.raw / Prisma $queryRawUnsafe,
  Python raw SQL f-strings, dangerouslySetInnerHTML, eval/Function,
  child_process.exec, subprocess shell=True, os.system)
- A08:2025 Insecure Deserialization (pickle.loads, yaml.load without SafeLoader)
- A10:2025 Mishandling of Exceptional Conditions (fail-open catch blocks,
  leaking stack traces in HTTP responses)
"""

import ast
import os
import re
from typing import List, Optional

from models import Finding, is_line_suppressed


# JavaScript / TypeScript patterns
_JS_DANGEROUS_HTML_RE = re.compile(r"dangerouslySetInnerHTML\s*=")
_JS_SANITIZED_RE = re.compile(
    r"(?:DOMPurify|dompurify|sanitizeHtml|sanitize\()", re.IGNORECASE
)
_JS_EVAL_RE = re.compile(r"\b(?:eval\s*\(|new\s+Function\s*\()")
_JS_EXEC_RE = re.compile(
    r"\b(?:exec|execSync)\s*\(\s*(?:`[^`]*\$\{|[^)]*\+\s*)"
)
_JS_RAW_SQL_RE = re.compile(
    r"(?:sql\.raw\s*\(|\$queryRawUnsafe\s*\(|\$executeRawUnsafe\s*\()"
)
_JS_SSRF_RE = re.compile(
    r"\b(?:fetch|axios\.(?:get|post|request))\s*\(\s*"
    r"(?:req\.(?:query|body|params)|request\.|url\.searchParams|params\.)",
    re.IGNORECASE,
)
_JS_CORS_WILDCARD_RE = re.compile(
    r"(?:Access-Control-Allow-Origin['\"]?\s*[:=,]\s*['\"]\*['\"]"
    r"|origin\s*:\s*(?:['\"]\*['\"]|true))"
)
_JS_CORS_CREDS_RE = re.compile(
    r"(?:Access-Control-Allow-Credentials['\"]?\s*[:=,]\s*['\"]?true"
    r"|credentials\s*:\s*true)",
    re.IGNORECASE,
)
_JS_INSECURE_COOKIE_RE = re.compile(
    r"(?:httpOnly\s*:\s*false|secure\s*:\s*false)", re.IGNORECASE
)
_JS_STACK_LEAK_RE = re.compile(
    r"(?:res\.(?:json|send)|new\s+Response)\s*\([^)]*(?:err|error)\.stack\b"
)
_JS_FAIL_OPEN_RE = re.compile(
    r"catch\s*(?:\([^)]*\))?\s*\{\s*(?:return\s+(?:true|next\(\)|"
    r"NextResponse\.next\(\))|//\s*ignore)",
    re.IGNORECASE,
)


def check_js_ts_file(
    lines: List[str], content: str, rel_path: str
) -> List[Finding]:
    """Audit JS/TS/JSX/TSX files for full-stack security flaws."""
    findings: List[Finding] = []
    norm_path = rel_path.replace("\\", "/")

    # File-level CORS wildcard + credentials check
    if _JS_CORS_WILDCARD_RE.search(content) and _JS_CORS_CREDS_RE.search(
        content
    ):
        if not is_line_suppressed(content, "FS-CORS-001"):
            for idx, line in enumerate(lines, start=1):
                if _JS_CORS_WILDCARD_RE.search(line):
                    findings.append(
                        Finding(
                            rule_id="FS-CORS-001",
                            file_path=norm_path,
                            line_number=idx,
                            severity="HIGH",
                            confidence="HIGH",
                            owasp="A02:2025",
                            category="CWE-942: Permissive Cross-Domain Policy",
                            title="Permissive CORS Origin With Credentials",
                            description=(
                                "Wildcard or reflected CORS origin configured "
                                "alongside credentials: true allows arbitrary "
                                "origins to make authenticated requests."
                            ),
                            code_snippet=line,
                            remediation=(
                                "Replace wildcard/true origin with an "
                                "explicit allowlist of trusted origins."
                            ),
                        )
                    )
                    break

    # Next.js middleware defense-in-depth check
    base = os.path.basename(norm_path).lower()
    if base in {"middleware.ts", "middleware.js"} and "next/server" in content:
        if not is_line_suppressed(content, "FS-NEXT-001"):
            findings.append(
                Finding(
                    rule_id="FS-NEXT-001",
                    file_path=norm_path,
                    line_number=1,
                    severity="INFO",
                    confidence="MEDIUM",
                    owasp="A01:2025",
                    category="CWE-863: Defense-in-Depth Authorization",
                    title="Next.js Middleware Detected: Verify DAL Auth",
                    description=(
                        "Next.js middleware should never be the sole "
                        "authorization boundary (cf. CVE-2025-29927). Verify "
                        "every protected Server Component, Server Action, and "
                        "API route re-checks session auth in the Data Access "
                        "Layer."
                    ),
                    code_snippet=lines[0] if lines else norm_path,
                    remediation=(
                        "Enforce session/role authorization inside each "
                        "Server Action, Route Handler, and Data Access Layer "
                        "function in addition to middleware."
                    ),
                )
            )

    for idx, line in enumerate(lines, start=1):
        # React XSS via dangerouslySetInnerHTML
        if _JS_DANGEROUS_HTML_RE.search(line) and not _JS_SANITIZED_RE.search(
            line
        ):
            if not is_line_suppressed(line, "FS-XSS-001"):
                findings.append(
                    Finding(
                        rule_id="FS-XSS-001",
                        file_path=norm_path,
                        line_number=idx,
                        severity="HIGH",
                        confidence="HIGH",
                        owasp="A05:2025",
                        category="CWE-79: Cross-Site Scripting (XSS)",
                        title="Unsanitized dangerouslySetInnerHTML Sink",
                        description=(
                            "React dangerouslySetInnerHTML renders raw HTML. "
                            "Unsanitized dynamic content leads directly to XSS."
                        ),
                        code_snippet=line,
                        remediation=(
                            "Sanitize HTML with DOMPurify or sanitize-html "
                            "before passing to dangerouslySetInnerHTML."
                        ),
                    )
                )

        # eval / new Function
        if _JS_EVAL_RE.search(line) and not is_line_suppressed(
            line, "FS-RCE-001"
        ):
            findings.append(
                Finding(
                    rule_id="FS-RCE-001",
                    file_path=norm_path,
                    line_number=idx,
                    severity="HIGH",
                    confidence="MEDIUM",
                    owasp="A05:2025",
                    category="CWE-95: Eval / Code Injection",
                    title="Dynamic Code Execution via eval() or new Function()",
                    description=(
                        "Dynamic code evaluation enables arbitrary JavaScript "
                        "execution if any tainted input reaches the call."
                    ),
                    code_snippet=line,
                    remediation=(
                        "Replace eval()/new Function() with JSON.parse(), "
                        "static dispatch maps, or a safe expression parser."
                    ),
                )
            )

        # Command injection via child_process exec with interpolation
        if _JS_EXEC_RE.search(line) and not is_line_suppressed(
            line, "FS-CMD-001"
        ):
            findings.append(
                Finding(
                    rule_id="FS-CMD-001",
                    file_path=norm_path,
                    line_number=idx,
                    severity="CRITICAL",
                    confidence="HIGH",
                    owasp="A05:2025",
                    category="CWE-78: OS Command Injection",
                    title="Interpolated Shell Command in exec/execSync",
                    description=(
                        "Passing interpolated strings to child_process.exec/"
                        "execSync invokes a shell and enables OS command "
                        "injection."
                    ),
                    code_snippet=line,
                    remediation=(
                        "Use execFile() or spawn() with shell: false and pass "
                        "arguments as a separate array."
                    ),
                )
            )

        # ORM Raw SQL (Drizzle sql.raw / Prisma $queryRawUnsafe)
        if _JS_RAW_SQL_RE.search(line) and not is_line_suppressed(
            line, "FS-SQLI-001"
        ):
            findings.append(
                Finding(
                    rule_id="FS-SQLI-001",
                    file_path=norm_path,
                    line_number=idx,
                    severity="CRITICAL",
                    confidence="HIGH",
                    owasp="A05:2025",
                    category="CWE-89: SQL Injection",
                    title="Unsafe Raw SQL Sink (Drizzle/Prisma)",
                    description=(
                        "sql.raw() / $queryRawUnsafe() bypasses ORM "
                        "parameterization and introduces SQL injection if "
                        "dynamic input is interpolated."
                    ),
                    code_snippet=line,
                    remediation=(
                        "Use parameterized tagged templates (Drizzle sql`...` "
                        "or Prisma $queryRaw`...`) or typed query builders."
                    ),
                )
            )

        # SSRF (OWASP A01:2025)
        if _JS_SSRF_RE.search(line) and not is_line_suppressed(
            line, "FS-SSRF-001"
        ):
            findings.append(
                Finding(
                    rule_id="FS-SSRF-001",
                    file_path=norm_path,
                    line_number=idx,
                    severity="HIGH",
                    confidence="MEDIUM",
                    owasp="A01:2025",
                    category="CWE-918: Server-Side Request Forgery (SSRF)",
                    title="Potential SSRF via User-Controlled Fetch URL",
                    description=(
                        "Server-side HTTP client appears to fetch a URL "
                        "derived directly from request input without "
                        "protocol/host allowlisting."
                    ),
                    code_snippet=line,
                    remediation=(
                        "Validate URL scheme (https only), enforce an "
                        "explicit hostname allowlist, and block private/"
                        "loopback/link-local IP ranges (169.254.169.254)."
                    ),
                )
            )

        # Insecure cookie flags
        if _JS_INSECURE_COOKIE_RE.search(line) and not is_line_suppressed(
            line, "FS-COOK-001"
        ):
            findings.append(
                Finding(
                    rule_id="FS-COOK-001",
                    file_path=norm_path,
                    line_number=idx,
                    severity="MEDIUM",
                    confidence="MEDIUM",
                    owasp="A02:2025",
                    category="CWE-614 / CWE-1004: Insecure Cookie Flags",
                    title="Cookie Explicitly Sets httpOnly: false or secure: false",
                    description=(
                        "Disabling httpOnly exposes cookies to XSS theft; "
                        "disabling secure allows transmission over plaintext "
                        "HTTP."
                    ),
                    code_snippet=line,
                    remediation=(
                        "Set `httpOnly: true`, `secure: true`, and "
                        "`sameSite: 'lax'` (or `'strict'`) on all session and "
                        "auth cookies."
                    ),
                )
            )

        # OWASP A10:2025 Stack trace leakage
        if _JS_STACK_LEAK_RE.search(line) and not is_line_suppressed(
            line, "FS-ERR-001"
        ):
            findings.append(
                Finding(
                    rule_id="FS-ERR-001",
                    file_path=norm_path,
                    line_number=idx,
                    severity="MEDIUM",
                    confidence="HIGH",
                    owasp="A10:2025",
                    category="CWE-209: Information Exposure Through Error",
                    title="Raw Error Stack Trace Returned in HTTP Response",
                    description=(
                        "Returning error.stack to API clients exposes "
                        "internal file paths, dependencies, and logic."
                    ),
                    code_snippet=line,
                    remediation=(
                        "Log full stack traces server-side with a request ID "
                        "and return a generic error payload to the client."
                    ),
                )
            )

    # OWASP A10:2025 Fail-open catch blocks
    for match in _JS_FAIL_OPEN_RE.finditer(content):
        line_no = content[: match.start()].count("\n") + 1
        snippet = lines[line_no - 1] if line_no <= len(lines) else ""
        if not is_line_suppressed(snippet, "FS-ERR-002"):
            findings.append(
                Finding(
                    rule_id="FS-ERR-002",
                    file_path=norm_path,
                    line_number=line_no,
                    severity="HIGH",
                    confidence="MEDIUM",
                    owasp="A10:2025",
                    category="CWE-636: Not Failing Securely (Fail-Open)",
                    title="Fail-Open Exception Handler Detected",
                    description=(
                        "Catch block returns true or calls next() on error, "
                        "potentially bypassing authentication, authorization, "
                        "or CAPTCHA verification during abnormal conditions."
                    ),
                    code_snippet=snippet,
                    remediation=(
                        "Fail closed (return false / HTTP 403 or 503) on "
                        "exceptions in security-critical paths."
                    ),
                )
            )

    return findings


def _dotted_name(node: ast.AST) -> str:
    """Resolve an AST Name or Attribute chain into a dotted identifier."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _dotted_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _expr_contains_sql_keyword(node: ast.AST) -> bool:
    """Return True if an AST expression contains a SQL command string."""
    sql_re = re.compile(r"\b(?:SELECT|INSERT|UPDATE|DELETE)\b", re.IGNORECASE)
    for sub in ast.walk(node):
        if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
            if sql_re.search(sub.value):
                return True
    return False


def _is_dynamic_sql_arg(arg: ast.AST) -> bool:
    """Return True if a Python execute() SQL argument is dynamically built."""
    if isinstance(arg, ast.JoinedStr):
        return _expr_contains_sql_keyword(arg)
    if isinstance(arg, ast.BinOp) and isinstance(arg.op, (ast.Mod, ast.Add)):
        return _expr_contains_sql_keyword(arg)
    if isinstance(arg, ast.Call) and isinstance(arg.func, ast.Attribute):
        if arg.func.attr == "format":
            return _expr_contains_sql_keyword(arg.func.value)
    return False


def check_python_file(
    lines: List[str], rel_path: str
) -> List[Finding]:
    """Audit Python source files via stdlib AST to avoid string false positives.

    Args:
        lines: Source file lines.
        rel_path: Repository-relative path.

    Returns:
        List of Python security findings.
    """
    findings: List[Finding] = []
    norm_path = rel_path.replace("\\", "/")
    source = "".join(lines)

    try:
        tree = ast.parse(source, filename=norm_path)
    except SyntaxError:
        return findings

    def _line_text(lineno: int) -> str:
        return lines[lineno - 1] if 1 <= lineno <= len(lines) else ""

    for node in ast.walk(tree):
        lineno: Optional[int] = getattr(node, "lineno", None)
        if lineno is None:
            continue
        line = _line_text(lineno)

        # Module/class DEBUG = True assignment
        if isinstance(node, ast.Assign):
            is_true = isinstance(node.value, ast.Constant) and (
                node.value.value is True
            )
            if is_true and any(
                isinstance(t, ast.Name) and t.id == "DEBUG"
                for t in node.targets
            ):
                if not is_line_suppressed(line, "PY-CFG-001"):
                    findings.append(
                        Finding(
                            rule_id="PY-CFG-001",
                            file_path=norm_path,
                            line_number=lineno,
                            severity="MEDIUM",
                            confidence="MEDIUM",
                            owasp="A02:2025",
                            category="CWE-489: Active Debug Code",
                            title="Python Web Debug Mode Hardcoded to True",
                            description=(
                                "Hardcoding DEBUG = True risks exposing "
                                "interactive debuggers and stack traces in "
                                "production."
                            ),
                            code_snippet=line,
                            remediation=(
                                "Control debug mode via an environment "
                                "variable defaulting to False."
                            ),
                        )
                    )
            continue

        if not isinstance(node, ast.Call):
            continue

        call_name = _dotted_name(node.func)
        attr_name = (
            node.func.attr if isinstance(node.func, ast.Attribute) else ""
        )

        # subprocess.*(..., shell=True)
        if call_name in {
            "subprocess.run",
            "subprocess.Popen",
            "subprocess.call",
            "subprocess.check_call",
            "subprocess.check_output",
        }:
            has_shell_true = any(
                kw.arg == "shell"
                and isinstance(kw.value, ast.Constant)
                and kw.value.value is True
                for kw in node.keywords
            )
            if has_shell_true and not is_line_suppressed(line, "PY-CMD-001"):
                findings.append(
                    Finding(
                        rule_id="PY-CMD-001",
                        file_path=norm_path,
                        line_number=lineno,
                        severity="HIGH",
                        confidence="HIGH",
                        owasp="A05:2025",
                        category="CWE-78: OS Command Injection",
                        title="subprocess Invoked With shell=True",
                        description=(
                            "Running subprocess with shell=True passes the "
                            "command through the OS shell, risking command "
                            "injection if any input is dynamic."
                        ),
                        code_snippet=line,
                        remediation=(
                            "Pass a list of arguments to subprocess.run(..., "
                            "shell=False)."
                        ),
                    )
                )

        # os.system / os.popen
        elif call_name in {"os.system", "os.popen"}:
            if not is_line_suppressed(line, "PY-CMD-002"):
                findings.append(
                    Finding(
                        rule_id="PY-CMD-002",
                        file_path=norm_path,
                        line_number=lineno,
                        severity="HIGH",
                        confidence="MEDIUM",
                        owasp="A05:2025",
                        category="CWE-78: OS Command Injection",
                        title="Shell Execution via os.system / os.popen",
                        description=(
                            "os.system() and os.popen() invoke a shell "
                            "directly and are vulnerable to command injection."
                        ),
                        code_snippet=line,
                        remediation=(
                            "Replace with subprocess.run([...], shell=False, "
                            "check=True)."
                        ),
                    )
                )

        # Bare eval() / exec()
        elif isinstance(node.func, ast.Name) and node.func.id in {
            "eval",
            "exec",
        }:
            if not is_line_suppressed(line, "PY-RCE-001"):
                findings.append(
                    Finding(
                        rule_id="PY-RCE-001",
                        file_path=norm_path,
                        line_number=lineno,
                        severity="HIGH",
                        confidence="MEDIUM",
                        owasp="A05:2025",
                        category="CWE-95: Code Injection",
                        title="Dynamic Python Execution via eval() or exec()",
                        description=(
                            "eval()/exec() executes arbitrary Python code and "
                            "leads to RCE if fed untrusted data."
                        ),
                        code_snippet=line,
                        remediation=(
                            "Use ast.literal_eval() for literals or "
                            "json.loads() for structured data."
                        ),
                    )
                )

        # pickle.load / pickle.loads
        elif call_name in {"pickle.load", "pickle.loads"}:
            if not is_line_suppressed(line, "PY-DES-001"):
                findings.append(
                    Finding(
                        rule_id="PY-DES-001",
                        file_path=norm_path,
                        line_number=lineno,
                        severity="CRITICAL",
                        confidence="HIGH",
                        owasp="A08:2025",
                        category="CWE-502: Deserialization of Untrusted Data",
                        title="Unsafe pickle.load / pickle.loads Call",
                        description=(
                            "Deserializing untrusted data with pickle "
                            "executes arbitrary Python code during unpickling."
                        ),
                        code_snippet=line,
                        remediation=(
                            "Use JSON or a schema-validated format instead of "
                            "pickle for external or client-controlled data."
                        ),
                    )
                )

        # yaml.load without SafeLoader / CSafeLoader
        elif call_name == "yaml.load":
            loader_kw = next(
                (kw for kw in node.keywords if kw.arg == "Loader"), None
            )
            loader_name = (
                _dotted_name(loader_kw.value) if loader_kw else ""
            )
            if not any(s in loader_name for s in ("SafeLoader", "CSafeLoader")):
                if not is_line_suppressed(line, "PY-DES-002"):
                    findings.append(
                        Finding(
                            rule_id="PY-DES-002",
                            file_path=norm_path,
                            line_number=lineno,
                            severity="HIGH",
                            confidence="HIGH",
                            owasp="A08:2025",
                            category="CWE-502: Unsafe YAML Deserialization",
                            title="yaml.load() Called Without SafeLoader",
                            description=(
                                "yaml.load() without SafeLoader can "
                                "instantiate arbitrary Python objects."
                            ),
                            code_snippet=line,
                            remediation=(
                                "Use yaml.safe_load() or pass "
                                "Loader=yaml.SafeLoader."
                            ),
                        )
                    )

        # Dynamic SQL inside cursor.execute(...)
        elif attr_name == "execute" and node.args:
            if _is_dynamic_sql_arg(node.args[0]):
                if not is_line_suppressed(line, "PY-SQLI-001"):
                    findings.append(
                        Finding(
                            rule_id="PY-SQLI-001",
                            file_path=norm_path,
                            line_number=lineno,
                            severity="CRITICAL",
                            confidence="HIGH",
                            owasp="A05:2025",
                            category="CWE-89: SQL Injection",
                            title=(
                                "Formatted or Concatenated SQL in Python "
                                "execute()"
                            ),
                            description=(
                                "SQL query built with f-strings, %, .format(), "
                                "or + passed to execute() allows SQL injection."
                            ),
                            code_snippet=line,
                            remediation=(
                                "Use DB-API parameterized queries: "
                                "cursor.execute('SELECT ... WHERE id = %s', "
                                "(user_id,))."
                            ),
                        )
                    )

        # app.run(..., debug=True)
        elif attr_name == "run":
            has_debug_true = any(
                kw.arg == "debug"
                and isinstance(kw.value, ast.Constant)
                and kw.value.value is True
                for kw in node.keywords
            )
            if has_debug_true and not is_line_suppressed(line, "PY-CFG-001"):
                findings.append(
                    Finding(
                        rule_id="PY-CFG-001",
                        file_path=norm_path,
                        line_number=lineno,
                        severity="MEDIUM",
                        confidence="MEDIUM",
                        owasp="A02:2025",
                        category="CWE-489: Active Debug Code",
                        title="Python Web Server Started With debug=True",
                        description=(
                            "Running Flask/web frameworks with debug=True in "
                            "production exposes interactive debuggers and "
                            "stack traces."
                        ),
                        code_snippet=line,
                        remediation=(
                            "Control debug mode via an environment variable "
                            "defaulting to False."
                        ),
                    )
                )

        # SSRF in requests.{get,post,put,delete,request}(request.*)
        elif call_name in {
            "requests.get",
            "requests.post",
            "requests.put",
            "requests.delete",
            "requests.request",
        } and node.args:
            first_arg = _dotted_name(node.args[0])
            if first_arg.startswith("request.") and not is_line_suppressed(
                line, "PY-SSRF-001"
            ):
                findings.append(
                    Finding(
                        rule_id="PY-SSRF-001",
                        file_path=norm_path,
                        line_number=lineno,
                        severity="HIGH",
                        confidence="MEDIUM",
                        owasp="A01:2025",
                        category="CWE-918: Server-Side Request Forgery (SSRF)",
                        title="Potential SSRF in Python requests Call",
                        description=(
                            "HTTP request URL appears sourced from user input "
                            "without allowlist validation."
                        ),
                        code_snippet=line,
                        remediation=(
                            "Validate scheme/hostname against an allowlist "
                            "and reject private/loopback/metadata IPs."
                        ),
                    )
                )

    return findings


def check_security_headers_config(
    content: str, rel_path: str
) -> List[Finding]:
    """Audit host/edge header config files for core OWASP A02:2025 headers."""
    findings: List[Finding] = []
    norm_path = rel_path.replace("\\", "/")
    base = os.path.basename(norm_path).lower()

    if base not in {
        "vercel.json",
        "netlify.toml",
        "_headers",
        ".htaccess",
    }:
        return findings

    if is_line_suppressed(content, "FS-HDR-001"):
        return findings

    low = content.lower()
    missing = []
    if "content-security-policy" not in low:
        missing.append("Content-Security-Policy")
    if "x-content-type-options" not in low:
        missing.append("X-Content-Type-Options")
    if "x-frame-options" not in low and "frame-ancestors" not in low:
        missing.append("X-Frame-Options / frame-ancestors")

    if missing:
        findings.append(
            Finding(
                rule_id="FS-HDR-001",
                file_path=norm_path,
                line_number=1,
                severity="LOW",
                confidence="MEDIUM",
                owasp="A02:2025",
                category="CWE-693: Missing Security Headers",
                title=(
                    f"Host Config Missing Security Headers ({len(missing)})"
                ),
                description=(
                    f"Hosting configuration '{norm_path}' does not declare: "
                    f"{', '.join(missing)}."
                ),
                code_snippet=norm_path,
                remediation=(
                    "Configure Content-Security-Policy, "
                    "X-Content-Type-Options: nosniff, "
                    "Strict-Transport-Security, Referrer-Policy, and "
                    "X-Frame-Options (or CSP frame-ancestors)."
                ),
            )
        )

    return findings
