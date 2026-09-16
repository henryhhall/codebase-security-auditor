# 🛡️ Codebase Security Auditor

[![Antigravity Skill](https://img.shields.io/badge/Antigravity-Skill-4285F4?style=flat-square&logo=google)](https://github.com/)
[![Python 3.8+](https://img.shields.io/badge/python-3.8+-blue.svg?style=flat-square)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=flat-square)](https://opensource.org/licenses/MIT)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg?style=flat-square)](#cli-pre-scanner)

An enterprise-grade **Antigravity Skill** and standalone **Static Heuristic Security Scanner** designed for autonomous AI agents and application security engineers.

**Codebase Security Auditor** conducts deep architectural reviews, static taint analysis, bot-mitigation audits, and vulnerability detection across modern web applications—with specialized rule engines for **WordPress**, **Astro (SSG/SSR)**, and universal full-stack environments.

---

## 📑 Table of Contents

- [Key Features](#-key-features)
- [Repository Structure](#-repository-structure)
- [Installation & Setup](#-installation--setup)
  - [Option A: Global Antigravity Skill](#option-a-global-antigravity-skill)
  - [Option B: Workspace-Level Skill](#option-b-workspace-level-skill)
  - [Option C: Standalone CLI Tool (No Agent Required)](#option-c-standalone-cli-tool-no-agent-required)
- [How to Use with Antigravity](#-how-to-use-with-antigravity)
- [CLI Pre-Scanner (`scan_heuristics.py`)](#-cli-pre-scanner-scan_heuristicspy)
- [Core Audit Vectors](#-core-audit-vectors)
  - [1. Bot Defense & Form Abuse](#1-bot-defense--form-abuse)
  - [2. WordPress Hardening](#2-wordpress-hardening)
  - [3. Astro (SSR/SSG) Security](#3-astro-ssrssg-security)
  - [4. Taint & Data-Flow Verification](#4-taint--data-flow-verification)
- [Audit Report Schema](#-audit-report-schema)
- [Contributing](#-contributing)
- [License](#-license)

---

## ✨ Key Features

- **Automated Agent Orchestration (`SKILL.md`):** Equips Google Antigravity agents with strict security protocols, source-to-sink taint analysis, and actionable remediation templates.
- **Zero-Dependency Static Heuristic Scanner:** Lightweight Python pre-scanner (`scripts/scan_heuristics.py`) requiring only standard Python 3.8+ (no `pip install` required).
- **Bot Mitigation & Form Abuse Audits:** Scrutinizes contact forms, lead capture, and auth endpoints for invisible decoy honeypots and server-side Cloudflare Turnstile / Google reCAPTCHA token verification.
- **WordPress Security Engine:** Pinpoints raw `$wpdb` SQL injections, missing nonce verifications (`check_admin_referer`), missing capability checks (`current_user_can`), unescaped output sinks, and checks for installed security plugins (Wordfence, Solid Security, WP Armour, Akismet, etc.).
- **Astro SSG/SSR Hardening:** Detects unsanitized dynamic markup injections (`set:html`), insecure API mutation routes, leaked server secrets in client bundles (`PUBLIC_`), and missing SSR middleware protections.
- **Taint & False-Positive Elimination:** Enforces source-to-sink validation so your agent doesn't flag safe, properly casted (e.g. `absint()`, Zod parsed) variables.

---

## 📁 Repository Structure

```text
codebase-security-auditor/
├── SKILL.md                          # Antigravity skill definition & agent instructions
├── README.md                         # Project documentation & GitHub overview
├── scripts/
│   └── scan_heuristics.py            # Standalone zero-dependency Python static pre-scanner
├── references/
│   ├── astro-security.md             # Astro API, SSR middleware, and set:html defense guide
│   ├── bot-defense.md                # Honeypots, Turnstile, and reCAPTCHA implementation rules
│   └── wordpress-security.md         # $wpdb preparation, nonces, capabilities, and escaping guide
└── examples/                         # Audit templates and reference outputs
```

---

## 🚀 Installation & Setup

You can use this skill either as an AI assistant skill inside **Google Antigravity** or as an independent CLI security scanner on any machine with Python installed.

### Option A: Global Antigravity Skill

To make this skill available across **all** your Antigravity workspaces:

#### Windows (PowerShell):
```powershell
# Clone or copy into your global Antigravity config directory
git clone https://github.com/<your-username>/codebase-security-auditor.git "$HOME\.gemini\config\skills\codebase-security-auditor"
```

#### macOS / Linux:
```bash
# Clone or copy into your global Antigravity config directory
git clone https://github.com/<your-username>/codebase-security-auditor.git ~/.gemini/config/skills/codebase-security-auditor
```

### Option B: Workspace-Level Skill

To bundle this skill within a specific repository for team collaboration:

```bash
# From the root of your project repository:
mkdir -p .agents/skills
git clone https://github.com/<your-username>/codebase-security-auditor.git .agents/skills/codebase-security-auditor
```

### Option C: Standalone CLI Tool (No Agent Required)

The static heuristic scanner does not require Antigravity to run:

```bash
git clone https://github.com/<your-username>/codebase-security-auditor.git
cd codebase-security-auditor
python scripts/scan_heuristics.py --help
```

---

## 🤖 How to Use with Antigravity

Once installed, Antigravity automatically detects the skill based on your prompts. You can activate it with natural prompts or slash commands:

### Natural Language Triggers
- *"Audit this repo for security flaws"*
- *"Check our contact forms for bot spam risks and verify honeypots"*
- *"Scan our WordPress plugins for SQL injection and missing nonces"*
- *"Review Astro endpoints for authentication and SSR secret leakage"*
- *"Perform a security audit on this repository"*

### Slash Command
```text
/security-auditor
```

### Typical Agent Workflow:
1. **Discovery:** The agent detects whether the target project is WordPress, Astro, Node.js, or Python.
2. **Pre-Scan:** The agent runs `scripts/scan_heuristics.py` to identify flagged candidate lines.
3. **Deep Verification:** The agent performs source-to-sink taint analysis to weed out false positives.
4. **Remediation Report:** Generates an executive vulnerability table and diff-based code fixes.

---

## 🔍 CLI Pre-Scanner (`scan_heuristics.py`)

The scanner inspects code for common high-risk patterns while automatically skipping non-source directories (`node_modules`, `.git`, `vendor`, `.astro`, `dist`, `build`, etc.).

### Usage:

```bash
# Scan current directory
python scripts/scan_heuristics.py --path .

# Scan a specific repository or project folder
python scripts/scan_heuristics.py --path /path/to/project

# Output machine-readable JSON (great for CI/CD pipelines)
python scripts/scan_heuristics.py --path /path/to/project --json > security-report.json
```

### Sample CLI Output:

```text
==============================================================================
 CODEBASE SECURITY AUDITOR - STATIC PRE-SCAN HEURISTICS REPORT
==============================================================================

>>> CRITICAL FINDINGS (1)
------------------------------------------------------------------------------
[CRITICAL] SQL Injection Risk in $wpdb Query
  Location:    wp-content/plugins/my-plugin/includes/db.php:42
  Category:    CWE-89 (SQL Injection)
  Mechanism:   Unprepared $wpdb query with dynamic variable concatenation.
  Code:        $wpdb->query("SELECT * FROM {$wpdb->prefix}logs WHERE id = " . $id);
  Remediation: Wrap in $wpdb->prepare() using %d, %f, or %s parameter placeholders.

>>> HIGH FINDINGS (1)
------------------------------------------------------------------------------
[HIGH] Missing Server-Side Bot / CAPTCHA Validation in API Route
  Location:    src/pages/api/contact.ts:14
  Category:    Bot Mitigation / Form Spam
  Mechanism:   Contact form handler processes mutations without honeypot or captcha token check.
  Remediation: Implement decoy honeypot trap and server-side Turnstile/reCAPTCHA token verification.

==============================================================================
TOTAL FINDINGS: 2 (Critical: 1, High: 1, Medium: 0, Low: 0)
==============================================================================
```

---

## 🛡️ Core Audit Vectors

### 1. Bot Defense & Form Abuse
- **Honeypot Decoy Validation:** Verifies hidden decoy inputs (`style="position: absolute; left: -9999px; opacity: 0; pointer-events: none;"`) and confirms server aborts when bots populate them.
- **Server-Side Token Verification:** Flags forms that only implement client-side CAPTCHA widgets without out-of-band server POST verification (`/siteverify`).
- **Brute-Force & Rate Limiting:** Audits login, password-reset, and OTP endpoints for rate limiting or account lockout controls.
- *Detailed patterns: [`references/bot-defense.md`](./references/bot-defense.md)*

### 2. WordPress Hardening
- **SQL Injection:** Ensures all `$wpdb->query()`, `$wpdb->get_results()`, and custom SQL strings utilize `$wpdb->prepare()` or strict whitelist mappings for identifiers.
- **Nonces & Authorization:** Enforces `check_admin_referer()`, `check_ajax_referer()`, and `current_user_can()` on state-changing hooks (`admin_post_*`, `wp_ajax_*`, REST routes).
- **Sanitization & Escaping:** Verifies sanitization on input (`sanitize_text_field`, `absint`) and escaping on output (`esc_html`, `esc_attr`, `wp_kses_post`).
- **WAF & Security Plugin Presence:** Verifies active protection plugins (Wordfence, Solid Security, Limit Login Attempts, WP Armour, CleanTalk).
- *Detailed patterns: [`references/wordpress-security.md`](./references/wordpress-security.md)*

### 3. Astro (SSR/SSG) Security
- **API Endpoint Protection:** Audits mutation endpoints in `src/pages/api/` for input validation, bot mitigation, and CSRF protection.
- **SSR Middleware Guarding:** Audits `src/middleware.ts` for route protection prior to page rendering.
- **Raw HTML Sinks (`set:html`):** Flags dynamic input rendering through `set:html` without prior sanitization via `DOMPurify` or `sanitize-html`.
- **Private vs Public Secrets:** Prevents sensitive tokens from leaking into client-side bundles via `PUBLIC_` prefixes.
- *Detailed patterns: [`references/astro-security.md`](./references/astro-security.md)*

### 4. Taint & Data-Flow Verification
Every vulnerability flagged by the agent follows source-to-sink taint analysis:
1. **Source:** Untrusted ingress (`$_POST`, `$_GET`, `Astro.request`, `request.json()`).
2. **Defenses:** Sanitizers, type casts, honeypots, or token verification along the execution path.
3. **Sink:** Database queries, shell executions, raw HTML outputs, or email dispatches.

---

## 📊 Audit Report Schema

When Antigravity generates an audit, findings are structured consistently:

```markdown
### `[CRITICAL]` CWE-89: SQL Injection in Custom User Query
- **File & Line:** `wp-content/plugins/portal/query.php:84`
- **Category:** CWE-89 (SQL Injection)
- **Deficiency Mechanism:** Untrusted `$_POST['user_id']` is directly concatenated into a raw database query without parameterization.
- **Current Pattern:**
```php
$user_id = $_POST['user_id'];
$user = $wpdb->get_row("SELECT * FROM {$wpdb->users} WHERE ID = " . $user_id);
```
- **Remediated Pattern:**
```php
$user_id = isset($_POST['user_id']) ? absint($_POST['user_id']) : 0;
$user = $wpdb->get_row(
    $wpdb->prepare("SELECT * FROM {$wpdb->users} WHERE ID = %d", $user_id)
);
```
- **Verification:** Execute with payload `' OR '1'='1` and verify query fails safely with parameterized type casting.
```

---

## 🤝 Contributing

Contributions are welcome! If you want to add new heuristics, support additional frameworks (e.g. Next.js, Django, Laravel), or refine existing detection patterns:

1. Fork the repository.
2. Create your feature branch (`git checkout -b feature/new-framework-audit`).
3. If modifying `scripts/scan_heuristics.py`, ensure code complies with PEP 8 and maintains zero third-party dependencies.
4. Commit your changes and open a Pull Request.

---

## 📄 License

This project is licensed under the [MIT License](LICENSE).
