# Universal Bot Defense & Form Abuse Reference

Guidelines for implementing and verifying bot mitigation across web platforms.

---

## 1. Invisible Decoy Honeypot Traps

Honeypots leverage the fact that automated spam bots parse the DOM and fill all input fields indiscriminately, while human users interact visually and do not populate hidden inputs.

### A. Frontend Form Implementation
Do not use `display: none;` alone, as sophisticated bots inspect computed styles. Instead, use absolute off-screen positioning with opacity zero and pointer-events disabled:

```html
<form action="/api/submit" method="POST">
  <!-- Legitimate fields -->
  <label for="full_name">Name</label>
  <input type="text" id="full_name" name="full_name" required>

  <label for="email_address">Email</label>
  <input type="email" id="email_address" name="email_address" required>

  <!-- Honeypot Trap Decoy -->
  <div style="position: absolute; left: -9999px; opacity: 0; pointer-events: none; height: 0; overflow: hidden;" aria-hidden="true">
    <label for="b_website_field">Leave this empty</label>
    <input 
      type="text" 
      id="b_website_field" 
      name="b_website_field" 
      tabindex="-1" 
      autocomplete="off"
    >
  </div>

  <button type="submit">Submit</button>
</form>
```

### B. Backend Verification Rule
If `b_website_field` contains any value (even whitespace), reject the submission immediately.
- Return HTTP 400 or HTTP 200 with silent discard (to prevent bots from learning trap names).

---

## 2. Server-Side CAPTCHA & Challenge Verification

Client-side challenge execution alone is completely ineffective; bots can bypass the browser or spoof `g-recaptcha-response`. The backend MUST make an out-of-band POST request to the verification provider.

### Providers & Endpoints:
- **Cloudflare Turnstile:** `POST https://challenges.cloudflare.com/turnstile/v0/siteverify`
- **Google reCAPTCHA v2 / v3:** `POST https://www.google.com/recaptcha/api/siteverify`

### Verification Checklist:
1. Extract token from request payload.
2. Confirm token is non-empty.
3. Transmit token + private secret key via backend HTTP client.
4. Verify response `success === true`.
5. For reCAPTCHA v3, verify `score >= 0.5` and action matches endpoint intent.

---

## 3. Rate Limiting & Brute-Force Prevention

Protect authentication endpoints (`/login`, `/reset-password`, `/verify-otp`) using:
- **Sliding-window rate limiting:** e.g., max 5 failed attempts per 15 minutes per IP/account.
- **Progressive delay (Exponential Backoff):** Add exponential sleep delays on repeated authentication failures.
- **Account Lockout:** Temporarily lock accounts after consecutive failed attempts.
- **WAF Rules:** Configure Cloudflare or Wordfence rate-limiting rules on sensitive routes.\n