# Astro Security & Defense Reference

A comprehensive guide for auditing and hardening Astro applications (SSG, SSR, and hybrid).

---

## 1. API Route Security (`src/pages/api/`)

Astro SSR and hybrid modes support server endpoints. Any mutation (POST/PUT/DELETE) must be guarded against abuse.

### A. Missing Validation & Bot Mitigation
```typescript
// VULNERABLE: Direct handler processing without token or honeypot validation
export const POST: APIRoute = async ({ request }) => {
  const data = await request.json();
  await sendContactEmail(data);
  return new Response(JSON.stringify({ success: true }));
};
```

### B. Secure API Route with Honeypot & Turnstile / reCAPTCHA
```typescript
// REMEDIATED: Complete server-side verification
import type { APIRoute } from 'astro';

export const POST: APIRoute = async ({ request }) => {
  try {
    const data = await request.json();
    const { email, message, hp_field, captcha_token } = data;

    // 1. Honeypot check: decoy input must be empty
    if (hp_field) {
      return new Response(JSON.stringify({ error: 'Bot detected' }), { status: 400 });
    }

    // 2. Server-side captcha verification
    if (!captcha_token) {
      return new Response(JSON.stringify({ error: 'Missing challenge token' }), { status: 400 });
    }

    const secretKey = import.meta.env.TURNSTILE_SECRET_KEY || process.env.TURNSTILE_SECRET_KEY;
    const verifyRes = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        secret: secretKey,
        response: captcha_token,
      }),
    });

    const verifyData = await verifyRes.json();
    if (!verifyData.success) {
      return new Response(JSON.stringify({ error: 'Verification failed' }), { status: 403 });
    }

    // 3. Process sanitized business logic
    await sendContactEmail({ email, message });

    return new Response(JSON.stringify({ success: true }), { status: 200 });
  } catch (err) {
    return new Response(JSON.stringify({ error: 'Internal Server Error' }), { status: 500 });
  }
};
```

---

## 2. SSR Middleware Route Protection

SSR projects must enforce route authentication in `src/middleware.ts` before rendering protected pages.

```typescript
// src/middleware.ts
import { defineMiddleware } from 'astro:middleware';

export const onRequest = defineMiddleware(async (context, next) => {
  const { pathname } = context.url;

  // Protect admin and dashboard routes
  if (pathname.startsWith('/admin') || pathname.startsWith('/dashboard')) {
    const sessionCookie = context.cookies.get('app_session')?.value;
    if (!sessionCookie || !isValidSession(sessionCookie)) {
      return context.redirect('/login');
    }
  }

  return next();
});
```

---

## 3. Safe Dynamic HTML Rendering (`set:html`)

Astro protects against XSS by escaping expressions `{untrustedContent}` by default. However, `set:html` directly injects raw markup.

### A. Vulnerable Pattern
```astro
---
// VULNERABLE: Direct rendering of dynamic or user-supplied markup
const { userBio } = Astro.props;
---
<div class="user-bio" set:html={userBio} />
```

### B. Secure Remediation
```astro
---
// REMEDIATED: Sanitize dynamic markup before rendering
import sanitizeHtml from 'sanitize-html';

const { userBio } = Astro.props;
const cleanBio = sanitizeHtml(userBio, {
  allowedTags: ['b', 'i', 'em', 'strong', 'a', 'p', 'ul', 'li'],
  allowedAttributes: {
    'a': ['href', 'target', 'rel']
  }
});
---
<div class="user-bio" set:html={cleanBio} />
```

---

## 4. Environment Variables & Secret Separation

- **Private Secrets:** Store in `.env` without `PUBLIC_` prefix, accessed via `import.meta.env.SECRET_KEY` or `astro:env/server`.
- **Public Client Variables:** Only variables explicitly prefixed with `PUBLIC_` (e.g., `PUBLIC_RECAPTCHA_SITE_KEY`) should be accessible in client-side scripts.
- **Audit Rule:** Never expose private API keys, database connection strings, or encryption keys with `PUBLIC_` prefixes.\n