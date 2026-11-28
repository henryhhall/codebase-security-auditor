# Full-Stack JS/TS (Next.js, React, Node) & Python Security Reference

Audit checklist and remediation patterns for modern full-stack JavaScript,
TypeScript, and Python applications aligned with OWASP Top 10:2025.

---

## 1. Next.js, React & Server Actions — Defense-in-Depth Auth

**Core Rule (Lesson from CVE-2025-29927):** Never rely solely on Next.js
`middleware.ts` for authentication or authorization. Middleware is an
optimistic routing layer; every Server Component, Server Action (`'use server'`),
Route Handler, and Data Access Layer (DAL) function must enforce authorization
directly.

```typescript
// REMEDIATED: Authorize inside the Server Action / Data Access Layer
'use server';
import { auth } from '@/lib/auth';
import { z } from 'zod';

const DeleteSchema = z.object({ projectId: z.string().uuid() });

export async function deleteProject(rawInput: unknown) {
  const session = await auth();
  if (!session?.user?.id) {
    throw new Error('Unauthorized');
  }

  const { projectId } = DeleteSchema.parse(rawInput);

  // Enforce ownership in the query itself (prevents IDOR / A01:2025)
  await db.delete(projects).where(
    and(eq(projects.id, projectId), eq(projects.ownerId, session.user.id))
  );
}
```

---

## 2. ORM Raw SQL & Injection Sinks (A05:2025)

### Drizzle & Prisma
- **Flag:** `sql.raw(...)`, `$queryRawUnsafe(...)`, `$executeRawUnsafe(...)`.
- **Fix:** Use typed query builders or parameterized tagged templates
  (`sql\`SELECT * FROM users WHERE id = ${userId}\``, `prisma.$queryRaw\`...\``).

### Node.js Command & Code Execution
- **Flag:** `eval()`, `new Function()`, `child_process.exec()` / `execSync()`
  with template literals or string concatenation.
- **Fix:** Use `execFile()` or `spawn()` with `shell: false` and an explicit
  argument array.

### React / DOM XSS
- **Flag:** `dangerouslySetInnerHTML`, `.innerHTML =`, `document.write()`.
- **Fix:** Render via JSX text escaping or sanitize with `DOMPurify.sanitize()`.

---

## 3. Server-Side Request Forgery — SSRF (A01:2025)

Any server-side `fetch()`, `axios`, or Python `requests` call accepting a URL
from user input (webhooks, link previews, PDF generators, image proxies) can
reach internal services or cloud metadata endpoints (`169.254.169.254`):

1. Parse with `new URL(input)` and enforce `protocol === 'https:'`.
2. Match `hostname` against a strict allowlist whenever possible.
3. Resolve DNS and reject private, loopback, link-local, and CGNAT IP ranges
   (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`,
   `169.254.0.0/16`, `::1`, `fc00::/7`) and disable untrusted HTTP redirects.

---

## 4. CORS & Cookie Misconfigurations (A02:2025)

- **Never** combine `Access-Control-Allow-Origin: *` (or blindly reflected
  `req.headers.origin`) with `Access-Control-Allow-Credentials: true`.
- Check every cookie setter for `httpOnly: true`, `secure: true`, and
  `sameSite: 'lax'` (or `'strict'`).

---

## 5. Python Backend Sinks

| Risk | Vulnerable Pattern | Secure Remediation |
| :--- | :--- | :--- |
| **Command Injection (CWE-78)** | `subprocess.run(f"ls {user}", shell=True)`, `os.system(...)` | `subprocess.run(["ls", safe_arg], shell=False, check=True)` |
| **SQL Injection (CWE-89)** | `cursor.execute(f"SELECT * FROM t WHERE id={uid}")` | `cursor.execute("SELECT * FROM t WHERE id = %s", (uid,))` |
| **Deserialization (CWE-502)** | `pickle.loads(data)`, `yaml.load(raw)` | `json.loads(data)`, `yaml.safe_load(raw)` |
| **Code Injection (CWE-95)** | `eval(expr)`, `exec(code)` | `ast.literal_eval(expr)` or structured parser |
| **Debug Exposure (CWE-489)** | `app.run(debug=True)`, `DEBUG = True` | Read from env var defaulting to `False` |
