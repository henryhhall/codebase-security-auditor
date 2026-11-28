# Universal Bot Defense & Form Abuse Reference

Guidelines for implementing and auditing bot mitigation across modern web
applications—updated for headless/AI-driven browser bots, Cloudflare Turnstile
best practices, and OWASP A10:2025 fail-closed handling.

---

## 1. Layered Bot Defense (Why Honeypots Alone Are Insufficient)

Modern headless Playwright and LLM-driven browser bots inspect computed CSS
visibility and ignore off-screen decoy inputs. Treat bot mitigation as a
**4-layer stack**:
1. **Managed Challenge or Proof-of-Work:** Cloudflare Turnstile (recommended)
   or privacy-preserving **ALTCHA** (self-hosted proof-of-work).
2. **Server-Side Rate Limiting:** Sliding-window throttling per IP, fingerprint,
   and account identifier (e.g., Cloudflare Rate Limiting, Upstash Redis,
   Wordfence).
3. **Invisible Decoy Honeypot:** Catches cheap DOM-scraping bots with zero UX
   friction.
4. **Minimum Submit-Time Check:** Signed/HMAC timestamp issued on render; reject
   submissions arriving faster than humanly possible (e.g., `< 1.5s`).

---

## 2. Invisible Decoy Honeypot Trap

Do not rely on `display: none;` alone or `tabindex="-1"` on unrelated elements.
Use an off-screen wrapper with `aria-hidden="true"` and an explicit decoy input:

```html
<form action="/api/contact" method="POST">
  <label for="full_name">Name</label>
  <input type="text" id="full_name" name="full_name" required>

  <label for="email_address">Email</label>
  <input type="email" id="email_address" name="email_address" required>

  <!-- Decoy Honeypot Input -->
  <div style="position: absolute; left: -9999px; opacity: 0; pointer-events: none; height: 0; overflow: hidden;" aria-hidden="true">
    <label for="hp_website">Leave this field empty</label>
    <input
      type="text"
      id="hp_website"
      name="hp_website"
      tabindex="-1"
      autocomplete="off"
    >
  </div>

  <button type="submit">Submit</button>
</form>
```

**Backend Rule:** If `hp_website` contains any non-empty value (including
whitespace), immediately abort (return HTTP 400 or silently discard).

---

## 3. Server-Side Challenge Verification (`siteverify`)

Client-side widgets alone provide zero security; attackers bypass the browser
and POST directly to your endpoint.

### Provider Notes
- **Cloudflare Turnstile (Recommended):**
  `POST https://challenges.cloudflare.com/turnstile/v0/siteverify`
  - **POST only:** Turnstile strictly rejects `GET` requests.
  - Supports drop-in reCAPTCHA migration via `?compat=recaptcha`.
  - Tokens are **single-use** and expire quickly (~5 minutes).
- **Google reCAPTCHA (v2 / v3 / Enterprise):**
  - Legacy keys have transitioned toward Google Cloud / reCAPTCHA Enterprise
    billing and stricter quotas.
  - For v3/Enterprise, verify `score >= 0.5` **and** `action` matches the
    specific endpoint.
- **ALTCHA (Privacy-First / Self-Hosted PoW):**
  - Verify the HMAC-signed challenge payload and proof-of-work solution
    server-side with single-use replay tracking.

### Backend Verification Checklist
1. Extract and confirm the challenge token is non-empty.
2. POST `secret`, `response` (token), and `remoteip` from the server with an
   explicit **2–3 second timeout** (`AbortSignal.timeout(3000)`).
3. Verify `outcome.success === true`.
4. **Verify `outcome.hostname`** matches your expected domain (prevents token
   harvesting across sites) and **`outcome.action`** matches the form action.
5. **Explicit Failure Policy (OWASP A10:2025):**
   - **Fail-Closed** (reject with HTTP 403/503) for login, registration,
     password reset, checkout, and paid/SMS/email-triggering endpoints.
   - Only consider fail-open for low-impact forms when paired with strict rate
     limiting and alerting.

```typescript
const res = await fetch(
  'https://challenges.cloudflare.com/turnstile/v0/siteverify',
  {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    signal: AbortSignal.timeout(3000),
    body: JSON.stringify({
      secret: process.env.TURNSTILE_SECRET_KEY,
      response: token,
      remoteip: clientIp,
    }),
  }
);

const outcome = await res.json();
if (!outcome.success || outcome.hostname !== EXPECTED_HOST) {
  return new Response(JSON.stringify({ error: 'Verification failed' }), {
    status: 403,
  });
}
```

---

## 4. Rate Limiting & Brute-Force Protection

Protect authentication and high-cost endpoints (`/login`, `/reset-password`,
`/verify-otp`, `/api/contact`) using:
- **Dual-key sliding windows:** Limit by **both** IP and account identifier
  (e.g., max 5 failed logins per 15 minutes) to stop distributed credential
  stuffing without enabling easy DoS lockouts.
- **Progressive delays / exponential backoff** on repeated failures.
- **Generic error messages** ("Invalid credentials") to prevent account
  enumeration.
