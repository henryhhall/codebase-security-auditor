# Codebase Security Auditor

[![Antigravity Skill](https://img.shields.io/badge/Antigravity-Skill-4285F4?style=flat-square&logo=google)](https://github.com/)
[![Python 3.8+](https://img.shields.io/badge/python-3.8+-blue.svg?style=flat-square)](https://www.python.org/)
[![OWASP Top 10:2025](https://img.shields.io/badge/OWASP-Top%2010%3A2025-crimson.svg?style=flat-square)](https://owasp.org/Top10/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=flat-square)](https://opensource.org/licenses/MIT)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg?style=flat-square)](#cli-pre-scanner)

An enterprise-grade **Antigravity Skill** and standalone **Static Heuristic
Security Scanner** aligned with **OWASP Top 10:2025**, designed for autonomous
AI agents and application security engineers.

**Codebase Security Auditor** conducts source-to-sink taint verification,
bot-mitigation audits, secret detection (with automatic redaction), and static
vulnerability scanning across **WordPress**, **Astro (SSG/SSR/Actions)**,
**Next.js / React / Node.js**, **Python**, and **AI / MCP / WebMCP** codebases.

---

## Key Features

- **OWASP Top 10:2025 Alignment:** Maps every finding to OWASP 2025 categories
  (including SSRF under A01:2025, Security Misconfiguration at #2, and the new
  A10:2025 Mishandling of Exceptional Conditions / fail-open detection), CWE
  tags, and Confidence ratings (`High` / `Medium` / `Low`).
- **Zero-Dependency Modular Python Scanner:** Standard-library Python 3.8+
  engine with CLI, JSON, and **SARIF 2.1.0** outputs, `--fail-on` CI gating,
  `--exclude` globs, inline `# security-audit-ignore` suppression, and
  automatic credential redaction.
- **High-Confidence Secret Scanning:** Detects AWS, OpenAI, Anthropic,
  Google/Gemini, GitHub, Stripe, Slack, Resend, PEM private keys, database URIs
  with passwords, tracked `.env` files, and client-exposed `PUBLIC_` /
  `NEXT_PUBLIC_` / `VITE_` secrets—without false-flagging safe public keys like
  `PUBLIC_TURNSTILE_SITE_KEY`.
- **WordPress & PHP Hardening:** Multi-line `$wpdb` SQLi (`%i` identifier
  placeholder guidance), PHP Object Injection (`unserialize`), LFI, obfuscated
  backdoors, `wp_ajax_nopriv_*`, REST `permission_callback`, `wp-config.php`,
  and security plugin inventory.
- **Astro (SSG/SSR/Actions) Hardening:** `set:html` & inline script XSS,
  `astro.config.*` (`security.checkOrigin`, CSP, `image.remotePatterns` SSRF),
  Astro Actions (`src/actions/`), webhook-aware API route checks, and strict
  middleware path-boundary validation.
- **Full-Stack JS/TS & Python Coverage:** Next.js middleware-only auth
  defense-in-depth, `dangerouslySetInnerHTML`, `eval`/`exec`, Drizzle `sql.raw`
  / Prisma `$queryRawUnsafe`, Python `subprocess(shell=True)`, `pickle.loads`,
  `yaml.load`, SSRF, CORS + credentials, insecure cookies, and security headers.
- **AI, MCP, WebMCP & Rules-File Backdoor Detection:** Detects hidden Unicode
  Tags (`U+E0000–U+E007F`), BiDi overrides (Trojan Source), and zero-width
  character smuggling across `.cursorrules`, `AGENTS.md`, `CLAUDE.md`,
  `GEMINI.md`, `SKILL.md`, and source files—plus MCP config, WebMCP tool
  confirmation, and OWASP LLM05 unsafe output checks.

---

## Repository Structure

```text
codebase-security-auditor/
├── SKILL.md                                  # Antigravity skill definition & workflow
├── README.md                                 # Overview, installation, CLI & CI usage
├── scripts/
│   ├── scan_heuristics.py                    # CLI entry point & stack-aware orchestrator
│   ├── models.py                             # Finding model, redaction, CLI/JSON/SARIF formatters
│   ├── rules_secrets.py                      # Provider keys, PEM, DB URIs, PUBLIC_ & .env checks
│   ├── rules_forms.py                        # Form honeypots, Turnstile/ALTCHA, siteverify audits
│   ├── rules_wordpress.py                    # $wpdb, XSS, unserialize, LFI, hooks, REST, wp-config
│   ├── rules_astro.py                        # set:html, Actions, API routes, middleware, astro.config
│   ├── rules_fullstack.py                    # Next.js/React/Node/Python sinks, SSRF, headers, A10
│   └── rules_agentic.py                      # Invisible Unicode backdoors, MCP/WebMCP, LLM05 sinks
├── references/
│   ├── owasp-2025-checklist.md               # OWASP Top 10:2025, headers, cookies, fail-closed A10
│   ├── astro-security.md                     # Astro Actions, checkOrigin, CSP, middleware, set:html
│   ├── wordpress-security.md                 # $wpdb %i, unserialize, LFI, REST, wp-config, WAF
│   ├── bot-defense.md                        # Turnstile POST/hostname/timeout, ALTCHA, AI-bot defense
│   ├── fullstack-js-python-security.md       # Next.js DAL auth, Drizzle/Prisma, SSRF, Python sinks
│   └── ai-mcp-security.md                    # Rules File Backdoor, MCP, WebMCP, LLM output handling
├── examples/
│   └── sample-audit-report.md                # Full Critical/High/Medium/Low OWASP 2025 report
└── tests/
    └── test_scanner.py                       # Built-in unittest regression suite (TP + FP guards)
```

---

## Installation & Setup

### Option A: Global Antigravity Skill (Windows PowerShell)
```powershell
git clone https://github.com/<your-username>/codebase-security-auditor.git "$HOME\.gemini\config\skills\codebase-security-auditor"
```

### Option B: Workspace-Level Skill
```bash
mkdir -p .agents/skills
git clone https://github.com/<your-username>/codebase-security-auditor.git .agents/skills/codebase-security-auditor
```

---

## CLI Pre-Scanner (`scan_heuristics.py`)

```powershell
# Standard formatted CLI report
python scripts/scan_heuristics.py --path .

# JSON output (both --format json and legacy --json are supported)
python scripts/scan_heuristics.py --path . --format json > security-report.json

# SARIF 2.1.0 output for GitHub Code Scanning / IDE integration
python scripts/scan_heuristics.py --path . --format sarif > results.sarif

# CI/CD security gate (exit code 1 on High or Critical findings)
python scripts/scan_heuristics.py --path . --fail-on high --exclude "tests/*"
```

### Inline Suppression
To suppress a verified false positive on a specific line, add a comment:
```typescript
const html = trustedStaticTemplate; // security-audit-ignore: ASTRO-XSS-001
```

---

## Running Regression Tests

```powershell
python -m unittest discover -s tests -v
```

---

## License

This project is licensed under the [MIT License](LICENSE).
