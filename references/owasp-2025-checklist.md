# OWASP Top 10:2025 & Hardening Reference

Quick-reference mapping for classifying codebase security findings against
**OWASP Top 10:2025**, plus cross-framework hardening standards for security
headers, cookies, and exception handling.

---

## 1. OWASP Top 10:2025 Codebase Mapping

| ID | Category | Primary Codebase Audit Checks |
| :--- | :--- | :--- |
| **A01:2025** | **Broken Access Control (incl. SSRF)** | Missing auth/capability checks (`current_user_can`, DAL auth beyond middleware), IDOR, permissive REST `permission_callback`, disabled CSRF `checkOrigin`, LFI/path traversal, and **SSRF** (`fetch`/HTTP requests to user-supplied URLs or wildcard image hosts). |
| **A02:2025** | **Security Misconfiguration** | Missing CSP/HSTS/XFO headers, CORS `*` + `credentials: true`, insecure cookies (`httpOnly: false`, `secure: false`), `WP_DEBUG=true`, Python `debug=True`, `PUBLIC_*` private secrets, tracked `.env` files. |
| **A04:2025** | **Cryptographic Failures** | Hardcoded API keys/PEM keys/DB credentials, weak/default WordPress salts, plaintext HTTP MCP endpoints, weak hashes (`md5`/`sha1`) for passwords or tokens. |
| **A05:2025** | **Injection** | SQLi (`$wpdb`, Drizzle `sql.raw`, Prisma `$queryRawUnsafe`, Python raw SQL), XSS (`set:html`, `dangerouslySetInnerHTML`, unescaped PHP echo), OS command injection (`exec`, `shell=True`), `eval`/`Function`, LLM unsafe output to sinks. |
| **A06:2025** | **Insecure Design** | Missing bot mitigation on public forms, missing rate limiting / account lockout, missing business-logic invariants or state-machine guards. |
| **A07:2025** | **Authentication Failures** | Missing brute-force protection on login/OTP/reset endpoints, weak session management, unsigned/unverified JWTs, predictable reset tokens. |
| **A08:2025** | **Software or Data Integrity Failures** | Unsafe deserialization (`unserialize()` without `allowed_classes`, `pickle.loads`, `yaml.load` without `SafeLoader`), unverified webhook signatures, BiDi/Trojan Source manipulation. |
| **A09:2025** | **Security Logging & Alerting Failures** | Silent auth/CAPTCHA failures with no structured security logging, logging raw passwords/tokens/PII, missing alerts on repeated auth lockouts. |
| **A10:2025** | **Mishandling of Exceptional Conditions** | **Fail-open** `catch` blocks (returning `true` or `next()` when auth/CAPTCHA throws), missing outbound HTTP timeouts, raw `error.stack` returned to clients, uncaught header/URL parsing crashes. |

---

## 2. OWASP A10:2025 — Fail-Closed Exception Handling

Never allow an exception in a security check to grant access:

```typescript
// VULNERABLE (Fail-Open): Network outage bypasses verification
try {
  const ok = await verifyTurnstile(token);
  if (!ok) return new Response('Forbidden', { status: 403 });
} catch {
  // Silently continues!
}

// REMEDIATED (Fail-Closed + Bounded Timeout + Safe Client Error)
try {
  const ok = await verifyTurnstile(token, { timeoutMs: 3000 });
  if (!ok) {
    return new Response(JSON.stringify({ error: 'Challenge failed' }), {
      status: 403,
    });
  }
} catch (err) {
  console.error('Verification error', { requestId, err });
  return new Response(
    JSON.stringify({ error: 'Verification temporarily unavailable' }),
    { status: 503 }
  );
}
```

---

## 3. Baseline Security Headers Checklist

Verify these headers are set in middleware, reverse proxy, or hosting config
(`vercel.json`, `netlify.toml`, `_headers`, `.htaccess`, `next.config.*`):

```text
Content-Security-Policy: default-src 'self'; script-src 'self' 'nonce-{RANDOM}'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; upgrade-insecure-requests
Strict-Transport-Security: max-age=31536000; includeSubDomains
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
Referrer-Policy: strict-origin-when-cross-origin
Permissions-Policy: camera=(), microphone=(), geolocation=()
```

---

## 4. Session & Auth Cookie Hardening

Every authentication or session cookie MUST set:
- `HttpOnly` (`httpOnly: true`) — blocks JavaScript `document.cookie` theft.
- `Secure` (`secure: true`) — restricts transmission to HTTPS.
- `SameSite=Lax` or `SameSite=Strict` — defends against cross-site CSRF.
- `__Host-` prefix where possible (requires `Secure`, `Path=/`, no `Domain`).
