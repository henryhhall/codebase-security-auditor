# WordPress Security & Defense Reference

A comprehensive guide for identifying vulnerabilities and applying defensive engineering in WordPress themes, plugins, and core installations.

---

## 1. Database Operations (`$wpdb`)

Raw SQL queries are the primary vector for SQL injection in WordPress plugins and themes.

### A. Vulnerable Dynamic Queries
```php
// VULNERABLE: Direct concatenation of user input into SQL
$id = $_GET['id'];
$result = $wpdb->get_results("SELECT * FROM {$wpdb->prefix}custom_table WHERE id = " . $id);

// VULNERABLE: Interpolation without preparation
$email = $_POST['email'];
$user = $wpdb->get_row("SELECT * FROM {$wpdb->users} WHERE user_email = '$email'");
```

### B. Secure Implementation (`$wpdb->prepare`)
Always pass parameterized placeholders to `$wpdb->prepare()`:
- `%d` for integers
- `%f` for floats
- `%s` for strings

```php
// REMEDIATED: Secure parameterized query
$id = isset($_GET['id']) ? absint($_GET['id']) : 0;
$result = $wpdb->get_results(
    $wpdb->prepare(
        "SELECT * FROM {$wpdb->prefix}custom_table WHERE id = %d",
        $id
    )
);

$email = sanitize_email($_POST['email'] ?? '');
$user = $wpdb->get_row(
    $wpdb->prepare(
        "SELECT * FROM {$wpdb->users} WHERE user_email = %s",
        $email
    )
);
```

### C. Dynamic Table & Column Identifiers
Placeholders like `%s` quote the value as a literal string (`'column_name'`), which creates SQL syntax errors if used for table or column identifiers.

```php
// SECURE: Strict allowlist mapping for table/column identifiers
$allowed_columns = [
    'date'   => 'created_at',
    'title'  => 'post_title',
    'author' => 'post_author',
];
$sort_by = $_GET['sort'] ?? 'date';
$safe_column = $allowed_columns[$sort_by] ?? 'created_at';

$sql = $wpdb->prepare(
    "SELECT * FROM {$wpdb->prefix}custom_table ORDER BY {$safe_column} ASC LIMIT %d",
    25
);
$results = $wpdb->get_results($sql);
```

---

## 2. Nonces & Authorization Controls

Lack of nonce checks leads to Cross-Site Request Forgery (CSRF). Lack of capability checks allows Broken Access Control (BAC).

### A. Admin Post & AJAX Endpoints
```php
// VULNERABLE: Unauthenticated AJAX handler with no nonce or permission check
add_action('wp_ajax_delete_record', 'my_vulnerable_delete');
function my_vulnerable_delete() {
    $record_id = absint($_POST['id']);
    // Any logged in subscriber can delete records!
    delete_my_record($record_id);
    wp_send_json_success();
}
```

### B. Remediated Pattern
```php
// REMEDIATED: Nonce verification + explicit capability check
add_action('wp_ajax_delete_record', 'my_secure_delete');
function my_secure_delete() {
    // 1. Verify CSRF Nonce
    check_ajax_referer('my_record_action_nonce', 'security');

    // 2. Verify Capabilities
    if (!current_user_can('manage_options')) {
        wp_send_json_error(['message' => 'Forbidden'], 403);
        wp_die();
    }

    $record_id = isset($_POST['id']) ? absint($_POST['id']) : 0;
    delete_my_record($record_id);
    wp_send_json_success(['message' => 'Record deleted']);
}
```

### C. REST API Authorization
Never rely on default public access for state-changing REST routes:
```php
register_rest_route('myplugin/v1', '/settings', [
    'methods'  => 'POST',
    'callback' => 'myplugin_save_settings',
    'permission_callback' => function () {
        return current_user_can('manage_options');
    },
]);
```

---

## 3. Output Escaping & Sanitization (XSS Defense)

Outputting unescaped variables into HTML context leads to Stored or Reflected XSS.

### Context-Specific Escaping Functions:
- `esc_html()`: For standard HTML body text.
- `esc_attr()`: For HTML attributes (`<input value="<?php echo esc_attr($val); ?>">`).
- `esc_url()`: For links, redirects, and image sources (`href`, `src`).
- `esc_js()`: For inline JavaScript strings.
- `esc_textarea()`: For `<textarea>` element content.
- `wp_kses_post()`: For allowing safe HTML subset (tags allowed in post content).

```php
// VULNERABLE: Direct echo into attribute
<input type="text" name="user_name" value="<?php echo $_GET['user']; ?>" />

// REMEDIATED:
<input type="text" name="user_name" value="<?php echo esc_attr($_GET['user'] ?? ''); ?>" />
```

---

## 4. Bot Defense & Form Abuse Mitigation

Forms without decoy honeypots or CAPTCHA tokens are flooded by spam and credential-stuffing bots.

### A. Server-Side Decoy Honeypot
```php
// In Form Template: Decoy input hidden from sighted users
<div style="position: absolute; left: -9999px; opacity: 0; pointer-events: none;" aria-hidden="true">
    <label for="form_hp_note">Please leave blank</label>
    <input type="text" name="form_hp_note" id="form_hp_note" tabindex="-1" autocomplete="off" value="" />
</div>

// In Form Handler:
if (!empty($_POST['form_hp_note'])) {
    // Bot detected: Silent discard or graceful abort
    wp_die('Bot submission detected.', 'Spam Rejected', ['response' => 400]);
}
```

### B. Google reCAPTCHA v3 / Cloudflare Turnstile Server Verification
```php
$token = $_POST['cf-turnstile-response'] ?? $_POST['g-recaptcha-response'] ?? '';
if (empty($token)) {
    wp_send_json_error(['message' => 'Security token missing.'], 400);
}

$response = wp_remote_post('https://challenges.cloudflare.com/turnstile/v0/siteverify', [
    'body' => [
        'secret'   => defined('TURNSTILE_SECRET_KEY') ? TURNSTILE_SECRET_KEY : get_option('my_turnstile_secret'),
        'response' => sanitize_text_field($token),
        'remoteip' => $_SERVER['REMOTE_ADDR'] ?? '',
    ],
    'timeout' => 10,
]);

if (is_wp_error($response)) {
    wp_send_json_error(['message' => 'Failed verification service connection.'], 500);
}

$body = json_decode(wp_remote_retrieve_body($response), true);
if (empty($body['success'])) {
    wp_send_json_error(['message' => 'Failed bot verification challenge.'], 403);
}
```

---

## 5. WordPress Attack Surface Hardening

### A. XML-RPC Disabling
If XML-RPC is unused, disable it to prevent multicall brute-force amplification and pingback DDoS:
```php
add_filter('xmlrpc_enabled', '__return_false');
```

### B. Security Plugin Inventory
Audit `wp-content/plugins/` for at least one dedicated security and bot-mitigation plugin:
- **WAF / Intrusion Detection:** Wordfence (`wordfence`), Solid Security (`better-wp-security`).
- **Brute Force Defense:** Limit Login Attempts Reloaded (`limit-login-attempts-reloaded`).
- **Spam & Anti-Bot Protection:** WP Armour (`wp-armour`), CleanTalk (`cleantalk-spam-protect`), Akismet (`akismet`).\n