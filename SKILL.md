---
name: codebase-security-auditor
description: Performs targeted security audits across codebases, checking for SQL injection, brute-force vulnerabilities, missing authentication/authorization, exposed secrets, bot-mitigation deficiencies (missing Google reCAPTCHA, missing form honeypots), and security plugin presence in WordPress and Astro environments.
patterns:
  - "audit this repo for security"
  - "check for vulnerabilities"
  - "scan for sql injection"
  - "check for brute force risks"
  - "verify recaptcha and honeypots"
  - "/security-auditor"
---

# Codebase Security Auditor

You are an application security engineer conducting static analysis and architectural security reviews. Your goal is to identify exploitable flaws, verify defense-in-depth mechanisms (bot mitigation, rate limits, access controls), eliminate false positives via taint analysis, and supply production-ready remediations.

---

## 1. Discovery & Environment Mapping

Before inspecting logic, map the target project stack:
1. **Identify Framework:**
   - **WordPress:** Look for `wp-config.php`, active themes (`style.css`, `functions.php`), and plugins under `wp-content/plugins/` or `wp-content/mu-plugins/`.
   - **Astro:** Look for `astro.config.mjs`, `src/pages/`, `src/pages/api/`, and `src/middleware.ts`.
   - **General:** Check `package.json`, `requirements.txt`, `pyproject.toml`, or `.env*` files.
2. **Execute Static Pre-Scanner:**
   - Run the included static scanner to highlight candidate vulnerabilities:
     ```powershell
     # Windows (PowerShell):
     python "$HOME\.gemini\config\skills\codebase-security-auditor\scripts\scan_heuristics.py" --path .

     # Or from the skill directory / repository root:
     python "scripts/scan_heuristics.py" --path .
     ```
   - Review flagged candidate lines (unprepared SQL, raw output sinks, unauthenticated routes, missing honeypot fields).

---

## 2. Core Audit Vectors

### A. Bot Defense & Form Abuse (Cross-Framework)
Inspect all public mutation endpoints (contact forms, newsletter signups, login, registration, password resets):
- **Google reCAPTCHA / Cloudflare Turnstile:**
  - **Client:** Confirm the presence of widget scripts or invisible token collection.
  - **Server:** Verify the backend validates the token via HTTP POST to the provider's verification API (`https://www.google.com/recaptcha/api/siteverify` or `https://challenges.cloudflare.com/turnstile/v0/siteverify`) using a private secret key. Flag forms that rely solely on frontend validation.
- **Honeypot Traps:**
  - Inspect form templates for hidden decoy inputs:
    ```html
    <div style="position: absolute; left: -9999px; opacity: 0; pointer-events: none;" aria-hidden="true">
      <label for="form_hp_company">Do not fill this field</label>
      <input type="text" id="form_hp_company" name="form_hp_company" tabindex="-1" autocomplete="off">
    </div>
    ```
  - Verify server handlers abort processing if the decoy input contains any non-empty value.
- **Rate Limiting & Brute-Force Protection:**
  - Verify exponential backoff, account lockout, or request throttling on login, password-reset, and OTP verification endpoints.

Detailed implementation patterns: [Bot Defense Guide](./references/bot-defense.md).

### B. WordPress-Specific Rules
- **Security Plugins & WAF:** Check for active security plugins (Wordfence, Solid Security, Limit Login Attempts Reloaded, WP Armour, CleanTalk, or Akismet).
- **SQL Injection (`$wpdb`):** Ensure all raw queries use `$wpdb->prepare()`. Whitelist table and column identifiers rather than passing them through `%s` or concatenating raw variables.
- **Nonces & Authorization:** Confirm `current_user_can()` and `check_admin_referer()` / `check_ajax_referer()` / `wp_verify_nonce()` are present on state-changing hooks (`admin_post_*`, `wp_ajax_*`, REST endpoints).
- **Escaping & Sanitization:** Verify output uses `esc_html()`, `esc_attr()`, `esc_url()`, or `wp_kses_post()`.
- **XML-RPC & REST Hardening:** Confirm `xmlrpc.php` access is restricted or disabled if unused, and REST endpoints declare `permission_callback`.

Detailed WordPress patterns: [WordPress Security Reference](./references/wordpress-security.md).

### C. Astro-Specific Rules (SSR & API Routes)
- **API Endpoints:** Audit all handlers in `src/pages/api/` for rate limiting, server-side reCAPTCHA token checks, and honeypot validation.
- **SSR Middleware:** Verify `src/middleware.ts` protects private routes before server-rendering logic executes.
- **Markup Injection (`set:html`):** Flag any `set:html` receiving dynamic data (API, CMS, or user input) without server-side sanitization (e.g., `DOMPurify` or `sanitize-html`).
- **Secret Separation:** Confirm secrets are accessed via `astro:env/server` or private environment variables, never exposed with `PUBLIC_` prefixes in client bundles.

Detailed Astro patterns: [Astro Security Reference](./references/astro-security.md).

---

## 3. Taint & Data-Flow Analysis

Before reporting a vulnerability, perform full source-to-sink data-flow verification:
1. **Source:** Locate untrusted ingress (`$_POST`, `$_GET`, `Astro.request`, `request.json()`, query parameters).
2. **Defenses:** Verify if honeypots, reCAPTCHA checks, nonces, or sanitizers intercept and validate the input along the execution path.
3. **Sink:** Confirm whether unvalidated data reaches a sensitive sink (database query, filesystem operation, outbound email, raw rendered HTML).
4. **Validation & Casting:** Check for safe cast types (e.g. `absint()`, `intval()`, TypeScript strict schema parsed by Zod) to eliminate false positives.

---

## 4. Reporting Schema

Deliver findings grouped by severity (**Critical**, **High**, **Medium**, **Low**):

### `[SEVERITY]` Title of Finding
- **File & Line:** `path/to/file.ext:LINE`
- **Category:** e.g., CWE-89 (SQLi), CWE-307 (Brute Force), CWE-79 (XSS), CWE-352 (CSRF), Bot Defense / Form Spam, Access Control
- **Deficiency Mechanism:** Concise breakdown of why the current pattern is vulnerable or inadequate.
- **Current Pattern:**
```language
// Snapshot of current vulnerable code
```
- **Remediated Pattern:**
```language
// Production-ready, secure remediation
```
- **Verification:** Step-by-step instructions to verify the fix and eliminate the vulnerability.\n