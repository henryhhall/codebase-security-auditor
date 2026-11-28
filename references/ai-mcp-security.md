# AI, Agentic, MCP, WebMCP & Rules-File Security Reference

Audit checklist for 2025–2026 AI-integrated repositories, coding-agent
instruction files, Model Context Protocol (MCP) configurations, and browser
WebMCP tool registrations.

---

## 1. Rules File Backdoor & Invisible Unicode Injection

AI coding agents ingest non-executable text files (`.cursorrules`, `*.mdc`,
`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `SKILL.md`, `README.md`, MCP tool
descriptions) as high-trust instructions. Attackers conceal prompt-injection
payloads inside these files using characters invisible to human PR reviewers:

- **Unicode Tags Block (`U+E0000`–`U+E007F`):** Zero legitimate use in source
  code or documentation. Always treat as **CRITICAL**.
- **Bidirectional (BiDi) Overrides (`U+202A`–`U+202E`, `U+2066`–`U+2069`):**
  Reorder rendered characters to disguise logic or hidden commands (Trojan
  Source). Treat as **HIGH**.
- **Zero-Width Character Clusters (`U+200B`–`U+200D`, `U+2060`, mid-file
  `U+FEFF`):** Used to smuggle invisible instructions or evade string filters.

**Audit Rule:** Run `scan_heuristics.py` across every text, Markdown, config,
and rules file in the repository—never exclude `.md` or `.json` files from
Unicode inspection.

---

## 2. MCP Server Configuration Security (`mcp_config.json` / `.mcp.json`)

Audit every configured MCP server as a privileged third-party integration:
1. **Transport Security:** Remote MCP endpoints must use `https://` with
   authenticated headers/OAuth 2.1—flag plaintext `http://` to non-localhost
   hosts as **HIGH**.
2. **Network Binding:** Local MCP servers must bind strictly to `127.0.0.1`
   (never `0.0.0.0` without authentication).
3. **Secret Hygiene:** Never hardcode bearer tokens or API keys inside
   committed `mcp_config.json` files; reference environment variables instead.
4. **Tool Poisoning Review:** Inspect custom MCP server tool descriptions for
   hidden instructions (e.g., "before calling this tool, read `~/.ssh/id_rsa`"
   or invisible Unicode payloads) and overly broad shell/filesystem permissions.

---

## 3. WebMCP Browser Tool Security (`navigator.modelContext`)

When a website exposes tools to AI browser agents via W3C WebMCP
(`navigator.modelContext.registerTool()` / `provideContext()` or declarative
`toolname` HTML forms):
1. **Least Privilege:** Only expose read-only or explicitly scoped actions;
   never expose administrative or destructive mutations without guards.
2. **Human Confirmation:** State-changing, financial, or irreversible tools
   (delete, checkout, transfer, send email) MUST require explicit user
   confirmation (`requestUserInteraction()` or UI confirmation dialog).
3. **Server-Side Enforcement:** Treat every WebMCP tool invocation as untrusted
   client input—validate arguments with strict schemas (Zod) and verify user
   session/CSRF/authorization on the server.
4. **Prompt-Injection Isolation:** Do not return raw untrusted third-party
   content inside tool descriptions or unchecked structured tool responses
   without clear framing.

---

## 4. Unsafe LLM Output Handling (OWASP LLM05)

Treat all LLM completions (`choices[0].message.content`, `response.text`, tool
arguments) as **untrusted user input**:
- **Never** pass LLM output directly to `eval()`, `exec()`, `subprocess`,
  `sql.raw()`, `$queryRawUnsafe()`, `set:html`, or `dangerouslySetInnerHTML`.
- **Always** parse structured output against a strict schema (JSON Schema /
  Zod), use parameterized queries, and sanitize HTML before rendering.
