# WordPress Security & Defense Reference

Comprehensive guide for auditing WordPress themes, custom plugins,
`mu-plugins`, and core configuration against modern WordPress threat patterns.

---

## 1. Database Operations (`$wpdb`) & `%i` Identifiers

Raw SQL concatenation remains a leading Critical vulnerability in custom
plugins. Always use `$wpdb->prepare()` with typed placeholders:
- `%d` — integers
- `%f` — floats
- `%s` — strings
- `%i` — **table and column identifiers** (supported since WordPress 6.2)

```php
// VULNERABLE: Concatenation and unescaped dynamic column
$id = $_GET['id'];
$sort = $_GET['sort'];
$wpdb->get_results("SELECT * FROM {$wpdb->prefix}leads WHERE id = " . $id . " ORDER BY " . $sort);

// REMEDIATED: Strict allowlist + %i identifier placeholder + %d value placeholder
$allowed_columns = [
    'date'   => 'created_at',
    'title'  => 'post_title',
    'author' => 'post_author',
];
$sort_key    = sanitize_key($_GET['sort'] ?? 'date');
$safe_column = $allowed_columns[$sort_key] ?? 'created_at';
$safe_id     = absint($_GET['id'] ?? 0);
$table       = $wpdb->prefix . 'leads';

$results = $wpdb->get_results(
    $wpdb->prepare(
        "SELECT * FROM %i WHERE id = %d ORDER BY %i ASC LIMIT %d",
        $table,
        $safe_id,
        $safe_column,
        25
    )
);
```

---

## 2. Nonces, Capabilities & REST API Authorization

Missing capability checks cause Broken Access Control (A01:2025); missing
nonces cause CSRF. Audit **both** on every state-changing handler:
- `wp_ajax_*` and `admin_post_*`: Require `check_ajax_referer()` /
  `check_admin_referer()` **and** `current_user_can('<capability>')`.
- `wp_ajax_nopriv_*`: Publicly callable by unauthenticated attackers! Confirm
  it is genuinely intended to be public, enforce nonce/Turnstile/rate-limiting,
  and never expose admin mutations via `nopriv`.
- `register_rest_route()`: State-changing (`POST`, `PUT`, `PATCH`, `DELETE`)
  endpoints must NEVER use `'permission_callback' => '__return_true'` unless
  strictly public and protected with bot defense and rate limiting.

```php
// REMEDIATED: AJAX handler with nonce + capability check
add_action('wp_ajax_delete_record', 'my_secure_delete');
function my_secure_delete() {
    check_ajax_referer('my_record_action_nonce', 'security');

    if (!current_user_can('manage_options')) {
        wp_send_json_error(['message' => 'Forbidden'], 403);
    }

    $record_id = absint($_POST['id'] ?? 0);
    delete_my_record($record_id);
    wp_send_json_success(['message' => 'Deleted']);
}
```

---

## 3. PHP Object Injection, LFI & Arbitrary File Uploads

These high-impact classes account for a large share of exploited WordPress
plugin vulnerabilities:

### A. PHP Object Injection (`unserialize()`)
Never pass user-controlled or untrusted database/cookie data into bare
`unserialize()`. Gadget chains in WordPress plugins escalate directly to RCE.
```php
// VULNERABLE
$prefs = unserialize($_COOKIE['user_prefs']);

// REMEDIATED (Prefer JSON; if unserialize is unavoidable, disable classes)
$prefs = json_decode(wp_unslash($_COOKIE['user_prefs'] ?? '{}'), true);
// Or: $prefs = unserialize($raw, ['allowed_classes' => false]);
```

### B. Local File Inclusion (LFI) & Path Traversal
Never pass `$_GET`/`$_POST` values into `include`, `require`, or
`file_get_contents`:
```php
// VULNERABLE
include plugin_dir_path(__FILE__) . 'templates/' . $_GET['tpl'] . '.php';

// REMEDIATED: Static allowlist mapping
$templates = [
    'summary' => 'summary.php',
    'detail'  => 'detail.php',
];
$key = sanitize_key($_GET['tpl'] ?? 'summary');
if (isset($templates[$key])) {
    include plugin_dir_path(__FILE__) . 'templates/' . $templates[$key];
}
```

### C. File Uploads
Use `wp_handle_upload()` with explicit `mimes` allowlists and
`wp_check_filetype_and_ext()`, never raw `move_uploaded_file()` trusting
`$_FILES['file']['type']`.

---

## 4. Output Escaping (XSS Defense)

Escape late, at the exact point of output:
- `esc_html()` — HTML body text
- `esc_attr()` — HTML attributes
- `esc_url()` — `href`, `src`, redirects
- `esc_js()` — inline JS strings
- `esc_textarea()` — `<textarea>` contents
- `wp_kses_post()` — vetted rich HTML subset

---

## 5. `wp-config.php`, XML-RPC & Layered WAF Hardening

1. **`wp-config.php` Checks:**
   - `WP_DEBUG` set to `false` (or `WP_DEBUG_DISPLAY` set to `false`).
   - `DISALLOW_FILE_EDIT` set to `true` (blocks wp-admin PHP editor RCE).
   - Unique random cryptographic salts (never `put your unique phrase here`).
   - `FORCE_SSL_ADMIN` set to `true`.
2. **XML-RPC:** Disable when unused to block multicall brute force and pingback
   SSRF/DDoS:
   ```php
   add_filter('xmlrpc_enabled', '__return_false');
   ```
3. **Obfuscated Malware Check:** Flag `eval(base64_decode(...))`,
   `gzinflate`, or unauthorized drop-ins in `wp-content/mu-plugins/`.
4. **Security Plugin Inventory:** Because newly disclosed WordPress plugin
   vulnerabilities face automated mass exploitation within ~5 hours, confirm at
   least one WAF / virtual-patching layer (`wordfence`, `patchstack`,
   `better-wp-security`) plus bot protection (`cloudflare-turnstile`,
   `wp-armour`, `cleantalk-spam-protect`, `akismet`).
