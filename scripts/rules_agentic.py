"""AI, Agentic, MCP, WebMCP, and Invisible-Unicode Backdoor heuristics.

Covers modern 2025-2026 AI & agentic codebase risks:
- Rules File Backdoor / Trojan Source via hidden Unicode characters:
  * Unicode Tags block (U+E0000-U+E007F)
  * Bidirectional (BiDi) override/isolate controls (U+202A-U+202E, U+2066-U+2069)
  * Suspicious zero-width character clusters (U+200B-U+200D, U+2060, mid-file FEFF)
- MCP server config security (mcp_config.json / .mcp.json: plaintext remote
  HTTP endpoints, 0.0.0.0 binding, inline credentials)
- WebMCP browser tool exposure (navigator.modelContext / document.modelContext
  exposing state-changing tools without confirmation or validation)
- Unsafe LLM output handling (piping LLM responses into eval/exec/SQL/HTML)
"""

import os
import re
from typing import List

from models import Finding, is_line_suppressed


# Bidirectional control characters used in Trojan Source attacks
_BIDI_CHARS = {
    "\u202a",
    "\u202b",
    "\u202c",
    "\u202d",
    "\u202e",
    "\u2066",
    "\u2067",
    "\u2068",
    "\u2069",
}

# Zero-width characters commonly abused to smuggle hidden prompts
_ZERO_WIDTH_CHARS = {
    "\u200b",
    "\u200c",
    "\u200d",
    "\u2060",
}

# AI instruction / rules / skill filenames with elevated backdoor impact
_AI_RULE_FILENAMES = {
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
    "agents.md",
    "claude.md",
    "gemini.md",
    "skill.md",
    "copilot-instructions.md",
}

_MCP_CONFIG_NAMES = {
    "mcp_config.json",
    ".mcp.json",
    "mcp.json",
}

_WEBMCP_REGISTER_RE = re.compile(
    r"(?:navigator|document)\.modelContext\.(?:registerTool|provideContext)",
    re.IGNORECASE,
)
_WEBMCP_MUTATION_RE = re.compile(
    r"\b(?:delete|remove|drop|transfer|pay|checkout|update|admin|exec|write)\b",
    re.IGNORECASE,
)
_WEBMCP_GUARD_RE = re.compile(
    r"(?:confirm|requestUserInteraction|humanApproval|authorize|checkAuth"
    r"|zod|z\.object|validate)",
    re.IGNORECASE,
)
_LLM_UNSAFE_SINK_RE = re.compile(
    r"(?:eval|exec|execSync|sql\.raw|\$queryRawUnsafe|set:html"
    r"|dangerouslySetInnerHTML)\s*[=(]\s*[^\n;]*"
    r"(?:choices\[0\]|message\.content|completion|llmResponse|aiOutput"
    r"|modelOutput|response\.text)",
    re.IGNORECASE,
)


def check_invisible_unicode(
    lines: List[str], rel_path: str
) -> List[Finding]:
    """Detect hidden Unicode Tags, BiDi overrides, and zero-width smuggling.

    Applies to all text files including AI rules files (.cursorrules,
    AGENTS.md, CLAUDE.md, GEMINI.md, SKILL.md), Markdown docs, configs,
    and source code.

    Args:
        lines: Source file lines.
        rel_path: Repository-relative path.

    Returns:
        List of invisible-Unicode backdoor findings.
    """
    findings: List[Finding] = []
    norm_path = rel_path.replace("\\", "/")
    base = os.path.basename(norm_path).lower()
    ext = os.path.splitext(base)[1]
    is_rule_file = base in _AI_RULE_FILENAMES or ext == ".mdc"

    tags_reported = False
    bidi_reported = False
    zw_reported = False

    for idx, line in enumerate(lines, start=1):
        if is_line_suppressed(line, "AI-UNI"):
            continue

        # 1. Unicode Tags block (U+E0000 - U+E007F): zero legitimate code use
        if not tags_reported and any(
            0xE0000 <= ord(ch) <= 0xE007F for ch in line
        ):
            tags_reported = True
            findings.append(
                Finding(
                    rule_id="AI-UNI-001",
                    file_path=norm_path,
                    line_number=idx,
                    severity="CRITICAL",
                    confidence="HIGH",
                    owasp="ASI04:2026",
                    category="CWE-116: Hidden Unicode Tags (Rules Backdoor)",
                    title="Invisible Unicode Tags Block Detected (U+E0000-E007F)",
                    description=(
                        "File contains invisible Unicode Tag characters "
                        "(U+E0000-U+E007F), the primary payload encoding for "
                        "Rules File Backdoors and hidden prompt injections "
                        "targeting AI coding agents."
                    ),
                    code_snippet=(
                        f"[Contains hidden U+E0000-U+E007F tags on line {idx}]"
                    ),
                    remediation=(
                        "Inspect the raw hex/codepoints immediately, strip "
                        "all U+E0000-U+E007F characters, and audit the commit "
                        "history for malicious prompt injection."
                    ),
                )
            )

        # 2. BiDi control characters (Trojan Source)
        if not bidi_reported and any(ch in _BIDI_CHARS for ch in line):
            bidi_reported = True
            findings.append(
                Finding(
                    rule_id="AI-UNI-002",
                    file_path=norm_path,
                    line_number=idx,
                    severity="HIGH",
                    confidence="HIGH",
                    owasp="A08:2025",
                    category="CWE-1007: Visually Identical / BiDi Control Chars",
                    title="Bidirectional (BiDi) Unicode Control Characters Found",
                    description=(
                        "Bidirectional override/isolate control characters "
                        "can visually reorder code or instructions during "
                        "human review (Trojan Source / hidden rules)."
                    ),
                    code_snippet=f"[Contains BiDi control characters on line {idx}]",
                    remediation=(
                        "Remove BiDi override/isolate control characters "
                        "(U+202A-U+202E, U+2066-U+2069) from source and docs."
                    ),
                )
            )

        # 3. Suspicious zero-width runs or mid-file BOM (ignore line 1 BOM)
        zw_count = sum(1 for ch in line if ch in _ZERO_WIDTH_CHARS)
        has_mid_bom = "\ufeff" in line and (idx > 1 or not line.startswith("\ufeff"))
        threshold = 2 if is_rule_file else 4

        if not zw_reported and (zw_count >= threshold or has_mid_bom):
            zw_reported = True
            findings.append(
                Finding(
                    rule_id="AI-UNI-003",
                    file_path=norm_path,
                    line_number=idx,
                    severity="HIGH" if is_rule_file else "MEDIUM",
                    confidence="MEDIUM",
                    owasp="ASI04:2026",
                    category="CWE-116: Zero-Width Character Smuggling",
                    title="Suspicious Zero-Width Unicode Characters Detected",
                    description=(
                        "Multiple zero-width characters or a mid-file BOM "
                        "detected, which can conceal malicious prompt text or "
                        "bypass static filters."
                    ),
                    code_snippet=(
                        f"[Contains {zw_count} zero-width chars on line {idx}]"
                    ),
                    remediation=(
                        "Strip zero-width characters (U+200B-U+200D, U+2060) "
                        "and review the surrounding text in a hex/codepoint "
                        "viewer."
                    ),
                )
            )

    return findings


def check_mcp_and_agentic_code(
    lines: List[str], content: str, rel_path: str
) -> List[Finding]:
    """Audit MCP configs, WebMCP tool registrations, and LLM output sinks."""
    findings: List[Finding] = []
    norm_path = rel_path.replace("\\", "/")
    base = os.path.basename(norm_path).lower()

    # 1. MCP Server configuration checks
    if base in _MCP_CONFIG_NAMES:
        for idx, line in enumerate(lines, start=1):
            if is_line_suppressed(line, "AI-MCP"):
                continue
            # Unencrypted non-localhost HTTP MCP endpoint
            if re.search(
                r"http://(?!(?:localhost|127\.0\.0\.1|\[::1\]))",
                line,
                re.IGNORECASE,
            ):
                findings.append(
                    Finding(
                        rule_id="AI-MCP-001",
                        file_path=norm_path,
                        line_number=idx,
                        severity="HIGH",
                        confidence="HIGH",
                        owasp="A04:2025",
                        category="CWE-319: Cleartext Transmission (MCP)",
                        title="Remote MCP Server Configured Over Plaintext HTTP",
                        description=(
                            "MCP server endpoint uses unencrypted http:// to a "
                            "non-localhost host, exposing tool calls and "
                            "tokens to interception or MITM tool poisoning."
                        ),
                        code_snippet=line,
                        remediation=(
                            "Use HTTPS (TLS) with OAuth 2.1 or mutually "
                            "authenticated tokens for remote MCP servers."
                        ),
                    )
                )

            if "0.0.0.0" in line:
                findings.append(
                    Finding(
                        rule_id="AI-MCP-002",
                        file_path=norm_path,
                        line_number=idx,
                        severity="HIGH",
                        confidence="MEDIUM",
                        owasp="A01:2025",
                        category="CWE-668: Exposed Local MCP Service",
                        title="MCP Server Bound to All Interfaces (0.0.0.0)",
                        description=(
                            "Binding an MCP server to 0.0.0.0 exposes local "
                            "agent tools to the surrounding network."
                        ),
                        code_snippet=line,
                        remediation=(
                            "Bind local MCP servers strictly to 127.0.0.1 and "
                            "require authentication for any network-reachable "
                            "server."
                        ),
                    )
                )

    # 2. WebMCP (navigator.modelContext / document.modelContext) checks
    ext = os.path.splitext(base)[1]
    if ext in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".mts", ".astro", ".html", ".php"}:
        if _WEBMCP_REGISTER_RE.search(content):
            for idx, line in enumerate(lines, start=1):
                if not _WEBMCP_REGISTER_RE.search(line):
                    continue
                if is_line_suppressed(line, "AI-WMCP-001"):
                    continue
                window = "".join(lines[idx - 1 : min(len(lines), idx + 25)])
                if _WEBMCP_MUTATION_RE.search(
                    window
                ) and not _WEBMCP_GUARD_RE.search(window):
                    findings.append(
                        Finding(
                            rule_id="AI-WMCP-001",
                            file_path=norm_path,
                            line_number=idx,
                            severity="HIGH",
                            confidence="MEDIUM",
                            owasp="ASI04:2026",
                            category="CWE-862: Unconfirmed Agentic Tool Action",
                            title=(
                                "State-Changing WebMCP Tool Lacks Confirmation "
                                "or Validation"
                            ),
                            description=(
                                "WebMCP tool registration appears to expose a "
                                "state-changing or destructive browser action "
                                "without explicit user confirmation "
                                "(requestUserInteraction) or schema validation."
                            ),
                            code_snippet=line,
                            remediation=(
                                "Validate all WebMCP tool inputs strictly, "
                                "enforce server-side authorization, and require "
                                "human confirmation for state-changing or "
                                "financial actions."
                            ),
                        )
                    )

    # 3. Unsafe LLM Output Handling (OWASP LLM05)
    for idx, line in enumerate(lines, start=1):
        if _LLM_UNSAFE_SINK_RE.search(line) and not is_line_suppressed(
            line, "AI-LLM-001"
        ):
            findings.append(
                Finding(
                    rule_id="AI-LLM-001",
                    file_path=norm_path,
                    line_number=idx,
                    severity="CRITICAL",
                    confidence="MEDIUM",
                    owasp="A05:2025",
                    category="OWASP LLM05: Improper Output Handling",
                    title="Untrusted LLM Output Passed to Dangerous Sink",
                    description=(
                        "Model output appears to flow directly into code "
                        "execution, raw SQL, or unsanitized HTML rendering, "
                        "allowing prompt injection to escalate to XSS/SQLi/RCE."
                    ),
                    code_snippet=line,
                    remediation=(
                        "Treat all LLM output as untrusted user input: "
                        "validate with strict schemas, parameterize SQL, and "
                        "sanitize HTML before rendering."
                    ),
                )
            )

    return findings
