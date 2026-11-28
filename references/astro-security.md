# Astro Security & Defense Reference

Comprehensive guide for auditing and hardening Astro applications (SSG, SSR,
Actions, Server Islands, and Middleware).

---

## 1. Astro Config Hardening (`astro.config.*`)

Audit `astro.config.mjs` / `astro.config.ts` first:
- **CSRF Origin Checking (`security.checkOrigin`):** Must be enabled (`true`,
  the default in modern Astro). Flag `checkOrigin: false` as **Critical** on
  cookie-authenticated SSR apps.
- **Composable Routing Pipelines (`astro/hono`, custom Node adapters):** Ensure
  security/origin middleware executes **before** Actions and Page dispatchers
  (lesson from CVE-2026-73423).
- **Content Security Policy (CSP):** Enable Astro's built-in CSP support
  (`security.csp` / `experimental.csp`) or emit strict nonce/hash CSP headers
  in `src/middleware.ts`. Watch `<ClientRouter />` and speculation rules when
  tightening `script-src`.
- **Image Proxy SSRF (`image.remotePatterns` / `image.domains`):** Never use
  `hostname: '**'` or `protocol: 'http'`; allowlist exact HTTPS image hosts.

```typescript
// astro.config.mjs — hardened baseline
import { defineConfig } from 'astro/config';

export default defineConfig({
  output: 'server',
  security: {
    checkOrigin: true,
  },
  image: {
    remotePatterns: [{ protocol: 'https', hostname: 'cdn.example.com' }],
  },
});
```

---

## 2. Astro Actions (`src/actions/`) & API Routes (`src/pages/api/`)

All mutating endpoints (`POST`, `PUT`, `PATCH`, `DELETE`, `ALL`, and
`defineAction`) must enforce input validation plus the appropriate guard:
- **Public forms (contact, newsletter):** Honeypot + submit-time check +
  server-side Cloudflare Turnstile / ALTCHA verification (with timeout and
  `hostname`/`action` check) + rate limiting.
- **Private endpoints / Actions:** Explicit session & role verification inside
  the handler (never rely exclusively on middleware).
- **Webhooks (Stripe, Clerk, GitHub):** Cryptographic HMAC signature
  verification using raw request body and constant-time comparison—do NOT
  demand CAPTCHA on signed machine-to-machine webhooks.

```typescript
// src/actions/index.ts — validated Astro Action with Turnstile & honeypot
import { defineAction, ActionError } from 'astro:actions';
import { z } from 'astro:schema';
import { TURNSTILE_SECRET_KEY } from 'astro:env/server';

export const server = {
  submitContact: defineAction({
    accept: 'form',
    input: z.object({
      name: z.string().min(1).max(100),
      email: z.string().email(),
      message: z.string().min(10).max(2000),
      hp_company: z.string().optional(),
      'cf-turnstile-response': z.string().min(1),
    }),
    handler: async (input, context) => {
      // 1. Decoy honeypot must be empty
      if (input.hp_company && input.hp_company.trim() !== '') {
        throw new ActionError({ code: 'BAD_REQUEST', message: 'Rejected' });
      }

      // 2. Server-side Turnstile POST verification with timeout
      const res = await fetch(
        'https://challenges.cloudflare.com/turnstile/v0/siteverify',
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          signal: AbortSignal.timeout(3000),
          body: JSON.stringify({
            secret: TURNSTILE_SECRET_KEY,
            response: input['cf-turnstile-response'],
            remoteip: context.clientAddress,
          }),
        }
      );

      const outcome = await res.json();
      if (!outcome.success || outcome.hostname !== context.url.hostname) {
        throw new ActionError({ code: 'FORBIDDEN', message: 'Bot check failed' });
      }

      await sendContactEmail({
        name: input.name,
        email: input.email,
        message: input.message,
      });
      return { ok: true };
    },
  }),
};
```

---

## 3. SSR Middleware & Defense-in-Depth Auth (`src/middleware.ts`)

Avoid loose prefix checks like `pathname.startsWith('/admin')` (which matches
`/admin-docs` and can be confused by base-path stripping). Always use exact or
trailing-slash boundary checks **and** re-verify authorization inside protected
pages, API routes, Server Islands (`server:defer`), and Actions.

```typescript
// src/middleware.ts
import { defineMiddleware } from 'astro:middleware';

const PROTECTED_PREFIXES = ['/admin', '/dashboard'];

function isProtectedPath(pathname: string): boolean {
  const normalized = pathname.replace(/\/+$/, '') || '/';
  return PROTECTED_PREFIXES.some(
    (prefix) => normalized === prefix || normalized.startsWith(`${prefix}/`)
  );
}

export const onRequest = defineMiddleware(async (context, next) => {
  if (isProtectedPath(context.url.pathname)) {
    const token = context.cookies.get('__Host-session')?.value;
    const user = token ? await verifySession(token) : null;
    if (!user) {
      return context.redirect('/login');
    }
    context.locals.user = user;
  }

  const response = await next();
  response.headers.set('X-Content-Type-Options', 'nosniff');
  response.headers.set('X-Frame-Options', 'DENY');
  response.headers.set('Referrer-Policy', 'strict-origin-when-cross-origin');
  return response;
});
```

---

## 4. XSS Defense: `set:html`, Inline Scripts & Dynamic Tags

Astro escapes `{expression}` automatically, but three surfaces bypass escaping:
1. **`set:html={data}`:** Always sanitize untrusted user/CMS HTML with
   `sanitize-html` or `isomorphic-dompurify`.
2. **`<script is:inline>` / `define:vars` / JSX `<script>` children:** Never
   interpolate raw user input directly into script/style blocks; pass structured
   data via `data-*` attributes or `<script type="application/json">` with
   `</` escaped as `\u003c/`.
3. **Dynamic Tag Names (`<Tag />`):** Restrict dynamic tag names against a
   strict allowlist (`const ALLOWED = new Set(['h2', 'h3', 'p'])`) so
   attacker-controlled tag strings cannot inject attributes (CVE-2026-126361).

```astro
---
import sanitizeHtml from 'sanitize-html';

const { userBio } = Astro.props;
const cleanBio = sanitizeHtml(userBio, {
  allowedTags: ['b', 'i', 'em', 'strong', 'a', 'p', 'ul', 'li'],
  allowedAttributes: { a: ['href', 'target', 'rel'] },
  allowedSchemes: ['https', 'mailto'],
});
---
<div class="user-bio" set:html={cleanBio} />
```

---

## 5. Environment Variable & Secret Separation

- **Server Secrets:** Declare in `astro.config.*` `env.schema` with
  `context: 'server', access: 'secret'` and import from `astro:env/server`.
- **Safe Public Keys:** Only publishable/public identifiers belong in `PUBLIC_`
  variables (e.g., `PUBLIC_TURNSTILE_SITE_KEY`, `PUBLIC_CLERK_PUBLISHABLE_KEY`).
- **Audit Rule:** Never prefix database URLs, signing secrets, private API keys,
  or service-role tokens with `PUBLIC_`.
