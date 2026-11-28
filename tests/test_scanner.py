"""Regression test suite for the modular static security pre-scanner.

Verifies both true-positive detection and false-positive guards across:
- Secret detection, automatic redaction, and safe PUBLIC_* site keys
- Form bot defenses, GET skipping, tabindex="-1" handling, Turnstile checks
- WordPress ($wpdb multiline, unserialize, LFI, nopriv/REST, wp-config)
- Astro (set:html, astro.config, Actions, webhook filtering, middleware)
- Full-stack JS/TS & Python sinks, SSRF, CORS, headers, A10 fail-open
- AI/Agentic (invisible Unicode Tags/BiDi/ZW, MCP config, WebMCP, LLM05)
- Inline suppression, SARIF 2.1.0 formatting, --json alias, and --fail-on
"""

import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

# Add scripts/ to import path
_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_SCRIPTS_DIR = os.path.join(_REPO_ROOT, "scripts")
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

import scan_heuristics  # noqa: E402
from models import format_sarif_report  # noqa: E402


def _write(base_dir: str, rel_path: str, content: str) -> str:
    """Create a file under base_dir with parent directories."""
    full_path = os.path.join(base_dir, rel_path)
    os.makedirs(os.path.dirname(full_path), exist_ok=True)
    with open(full_path, "w", encoding="utf-8") as handle:
        handle.write(content)
    return full_path


class TestSecurityAuditor(unittest.TestCase):
    """End-to-end true-positive and false-positive scanner tests."""

    def test_secrets_detection_redaction_and_safe_public_keys(self) -> None:
        """Detect provider secrets with redaction; allow PUBLIC_*_SITE_KEY."""
        fake_openai = "sk-" + "proj-" + "AbCdEfGhIjKlMnOpQrStUvWxYz1234"
        fake_aws = "AKIA" + "IOSFODNN7REALKEY"
        fake_db = "postgres://" + "admin:SuperSecretPass99" + "@db.local/app"
        leaked_var = "PUBLIC_" + "STRIPE_SECRET"

        with tempfile.TemporaryDirectory() as tmp:
            _write(
                tmp,
                "config/app.json",
                json.dumps(
                    {
                        "openai": fake_openai,
                        "aws": fake_aws,
                        "db": fake_db,
                    }
                ),
            )
            _write(
                tmp,
                "src/env.ts",
                (
                    "export const siteKey = "
                    "import.meta.env.PUBLIC_TURNSTILE_SITE_KEY;\n"
                    "export const pub = "
                    "import.meta.env.NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY;\n"
                    f"export const leaked = import.meta.env.{leaked_var};\n"
                ),
            )
            findings = scan_heuristics.SecurityAuditor(tmp).audit_codebase()

        rule_ids = {f.rule_id for f in findings}
        self.assertIn("SEC-OAI-001", rule_ids)
        self.assertIn("SEC-AWS-001", rule_ids)
        self.assertIn("SEC-DB-001", rule_ids)
        self.assertIn("SEC-PUB-001", rule_ids)

        # Ensure safe public site/publishable keys are NOT flagged
        pub_findings = [f for f in findings if f.rule_id == "SEC-PUB-001"]
        self.assertEqual(len(pub_findings), 1)
        self.assertIn(leaked_var, pub_findings[0].code_snippet)

        # Ensure raw credentials are redacted in output snippets
        for finding in findings:
            self.assertNotIn(fake_openai, finding.code_snippet)
            self.assertNotIn("SuperSecretPass99", finding.code_snippet)

    def test_forms_and_turnstile_verification(self) -> None:
        """Flag unprotected POST form, ignore GET form, catch Turnstile GET."""
        with tempfile.TemporaryDirectory() as tmp:
            _write(
                tmp,
                "form.html",
                (
                    # Safe GET search form
                    '<form method="GET" action="/search">'
                    '<input type="text" name="q"></form>\n'
                    # Vulnerable POST form with unrelated tabindex="-1" button
                    '<form method="POST" action="/lead">'
                    '<button type="button" tabindex="-1">Close</button>'
                    '<input type="email" name="email"></form>\n'
                    # Safe POST form with Turnstile + honeypot
                    '<form method="POST" action="/safe">'
                    '<input type="text" name="hp_company" tabindex="-1">'
                    '<div class="cf-turnstile"></div></form>\n'
                ),
            )
            _write(
                tmp,
                "verify.ts",
                (
                    "export async function check(t: string) {\n"
                    "  const r = await axios.get("
                    "'https://challenges.cloudflare.com/turnstile/v0/"
                    "siteverify?response=' + t);\n"
                    "  return r.data;\n"
                    "}\n"
                ),
            )
            findings = scan_heuristics.SecurityAuditor(tmp).audit_codebase()

        form_findings = [f for f in findings if f.rule_id == "BOT-FORM-001"]
        self.assertEqual(len(form_findings), 1)
        self.assertEqual(form_findings[0].line_number, 2)

        rule_ids = {f.rule_id for f in findings}
        self.assertIn("BOT-TURN-001", rule_ids)
        self.assertIn("BOT-TIME-001", rule_ids)

    def test_wordpress_rules(self) -> None:
        """Detect WP SQLi, unserialize, LFI, nopriv, REST, and wp-config."""
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "wp-content", "plugins", "my-plug"))
            _write(
                tmp,
                "wp-config.php",
                (
                    "<?php\n"
                    "define('WP_DEBUG', true);\n"
                    "define('AUTH_KEY', 'put your unique phrase here');\n"
                ),
            )
            _write(
                tmp,
                "wp-content/plugins/my-plug/plugin.php",
                (
                    "<?php\n"
                    "$wpdb->get_results(\n"
                    '  "SELECT * FROM {$wpdb->prefix}leads WHERE id = " '
                    ". $_GET['id']\n"
                    ");\n"
                    "$safe = $wpdb->get_row(\n"
                    '  $wpdb->prepare("SELECT * FROM %i WHERE id = %d", '
                    "$table, $id)\n"
                    ");\n"
                    "$obj = unserialize($_COOKIE['prefs']);\n"
                    "$ok = unserialize($raw, ['allowed_classes' => false]);\n"
                    "include $_GET['page'] . '.php';\n"
                    "add_action('wp_ajax_nopriv_wipe', 'wipe_db');\n"
                    "register_rest_route('demo/v1', '/save', [\n"
                    "  'methods' => 'POST',\n"
                    "  'callback' => 'save_fn',\n"
                    "  'permission_callback' => '__return_true',\n"
                    "]);\n"
                ),
            )
            findings = scan_heuristics.SecurityAuditor(tmp).audit_codebase()

        rule_ids = {f.rule_id for f in findings}
        self.assertIn("WP-PLUG-001", rule_ids)
        self.assertIn("WP-CFG-001", rule_ids)
        self.assertIn("WP-CFG-002", rule_ids)
        self.assertIn("WP-CFG-003", rule_ids)
        self.assertIn("WP-SQLI-001", rule_ids)
        self.assertIn("WP-POI-001", rule_ids)
        self.assertIn("WP-LFI-001", rule_ids)
        self.assertIn("WP-AUTH-001", rule_ids)
        self.assertIn("WP-REST-001", rule_ids)

        # Prepared query and allowed_classes => false must not be flagged
        self.assertEqual(
            len([f for f in findings if f.rule_id == "WP-SQLI-001"]), 1
        )
        self.assertEqual(
            len([f for f in findings if f.rule_id == "WP-POI-001"]), 1
        )

    def test_astro_rules_and_webhook_filtering(self) -> None:
        """Detect Astro config/XSS/Actions/middleware bugs; skip webhooks."""
        with tempfile.TemporaryDirectory() as tmp:
            _write(
                tmp,
                "astro.config.mjs",
                (
                    "export default {\n"
                    "  output: 'server',\n"
                    "  security: { checkOrigin: false },\n"
                    "  image: { remotePatterns: [{ hostname: '**' }] },\n"
                    "};\n"
                ),
            )
            _write(
                tmp,
                "src/pages/bio.astro",
                (
                    "<div set:html={rawBio} />\n"
                    "<div set:html={sanitizeHtml(rawBio)} />\n"
                ),
            )
            _write(
                tmp,
                "src/pages/api/contact.ts",
                "export const POST = async () => new Response('ok');\n",
            )
            _write(
                tmp,
                "src/pages/api/stripe-webhook.ts",
                (
                    "export const POST = async ({ request }) => {\n"
                    "  const sig = request.headers.get('stripe-signature');\n"
                    "  return new Response(sig);\n"
                    "};\n"
                ),
            )
            _write(
                tmp,
                "src/actions/index.ts",
                "export const act = defineAction({ handler: async () => 1 });\n",
            )
            _write(
                tmp,
                "src/middleware.ts",
                "if (pathname.startsWith('/admin')) { return redirect('/'); }\n",
            )
            findings = scan_heuristics.SecurityAuditor(tmp).audit_codebase()

        rule_ids = {f.rule_id for f in findings}
        self.assertIn("ASTRO-CFG-001", rule_ids)
        self.assertIn("ASTRO-CFG-002", rule_ids)
        self.assertIn("ASTRO-CFG-003", rule_ids)
        self.assertIn("ASTRO-XSS-001", rule_ids)
        self.assertIn("ASTRO-API-001", rule_ids)
        self.assertIn("ASTRO-ACT-001", rule_ids)
        self.assertIn("ASTRO-MW-001", rule_ids)

        # Only contact.ts should be flagged, NOT stripe-webhook.ts
        api_findings = [f for f in findings if f.rule_id == "ASTRO-API-001"]
        self.assertEqual(len(api_findings), 1)
        self.assertTrue(api_findings[0].file_path.endswith("contact.ts"))

    def test_fullstack_js_python_and_headers(self) -> None:
        """Detect Drizzle raw SQL, SSRF, CORS, fail-open, Python & headers."""
        with tempfile.TemporaryDirectory() as tmp:
            _write(
                tmp,
                "api/server.ts",
                (
                    "const cors = { origin: '*', credentials: true };\n"
                    "const q = sql.raw(`SELECT * FROM t WHERE id=${id}`);\n"
                    "const r = await fetch(req.query.targetUrl);\n"
                    "try { verify(); } catch (e) { return true; }\n"
                    "res.json({ detail: err.stack });\n"
                    "const el = <div dangerouslySetInnerHTML={{ __html: x }} />;\n"
                ),
            )
            _write(
                tmp,
                "worker.py",
                (
                    "import os, pickle, subprocess, yaml\n"
                    "subprocess.run(cmd, shell=True)\n"
                    "data = pickle.loads(blob)\n"
                    "cfg = yaml.load(raw)\n"
                    "safe_cfg = yaml.load(raw, Loader=yaml.SafeLoader)\n"
                    'cur.execute(f"SELECT * FROM users WHERE id = {uid}")\n'
                ),
            )
            _write(tmp, "vercel.json", '{"cleanUrls": true}\n')
            findings = scan_heuristics.SecurityAuditor(tmp).audit_codebase()

        rule_ids = {f.rule_id for f in findings}
        self.assertIn("FS-CORS-001", rule_ids)
        self.assertIn("FS-SQLI-001", rule_ids)
        self.assertIn("FS-SSRF-001", rule_ids)
        self.assertIn("FS-ERR-002", rule_ids)
        self.assertIn("FS-ERR-001", rule_ids)
        self.assertIn("FS-XSS-001", rule_ids)
        self.assertIn("PY-CMD-001", rule_ids)
        self.assertIn("PY-DES-001", rule_ids)
        self.assertIn("PY-DES-002", rule_ids)
        self.assertIn("PY-SQLI-001", rule_ids)
        self.assertIn("FS-HDR-001", rule_ids)
        self.assertEqual(
            len([f for f in findings if f.rule_id == "PY-DES-002"]), 1
        )

    def test_ai_mcp_webmcp_and_invisible_unicode(self) -> None:
        """Detect Unicode Tags backdoor, BiDi, HTTP MCP, WebMCP, LLM05."""
        tag_char = chr(0xE0041)
        bidi_char = "\u202e"
        with tempfile.TemporaryDirectory() as tmp:
            _write(
                tmp,
                "AGENTS.md",
                f"# Project Rules\nNormal text{tag_char}hidden\n",
            )
            _write(
                tmp,
                "src/trojan.ts",
                f"const access = 'user'; // {bidi_char} admin\n",
            )
            _write(
                tmp,
                "mcp_config.json",
                '{"url": "http://mcp.remote.example/sse", "host": "0.0.0.0"}\n',
            )
            _write(
                tmp,
                "src/webmcp.ts",
                (
                    "navigator.modelContext.registerTool({\n"
                    "  name: 'deleteAccount',\n"
                    "  execute: async () => fetch('/api/delete'),\n"
                    "});\n"
                    "const out = " + "ev" + "al(choices[0].message.content);\n"
                ),
            )
            findings = scan_heuristics.SecurityAuditor(tmp).audit_codebase()

        rule_ids = {f.rule_id for f in findings}
        self.assertIn("AI-UNI-001", rule_ids)
        self.assertIn("AI-UNI-002", rule_ids)
        self.assertIn("AI-MCP-001", rule_ids)
        self.assertIn("AI-MCP-002", rule_ids)
        self.assertIn("AI-WMCP-001", rule_ids)
        self.assertIn("AI-LLM-001", rule_ids)

    def test_inline_suppression_sarif_and_fail_on(self) -> None:
        """Verify inline ignore, valid SARIF 2.1.0, --json alias, --fail-on."""
        with tempfile.TemporaryDirectory() as tmp:
            _write(
                tmp,
                "suppressed.py",
                "import pickle\npickle.loads(b)  # security-audit-ignore: PY-DES-001\n",
            )
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc_clean = scan_heuristics.main(
                    ["--path", tmp, "--json", "--fail-on", "high"]
                )
            self.assertEqual(rc_clean, 0)
            self.assertEqual(json.loads(buf.getvalue()), [])

            # Add an unsuppressed CRITICAL finding
            _write(tmp, "vuln.py", "import pickle\npickle.loads(b)\n")
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc_fail = scan_heuristics.main(
                    ["--path", tmp, "--format", "sarif", "--fail-on", "high"]
                )
            self.assertEqual(rc_fail, 1)
            sarif = json.loads(buf2.getvalue())
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(len(sarif["runs"][0]["results"]), 1)
            self.assertEqual(
                sarif["runs"][0]["results"][0]["ruleId"], "PY-DES-001"
            )

            # Direct formatter smoke test
            findings = scan_heuristics.SecurityAuditor(tmp).audit_codebase()
            self.assertIn('"version": "2.1.0"', format_sarif_report(findings))


if __name__ == "__main__":
    unittest.main()
