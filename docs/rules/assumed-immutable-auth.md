# RC4070: Authentication Bypass by Assumed-Immutable Data

- **Rule:** `RC4070`
- **Slug:** `assumed-immutable-auth`
- **CWE:** CWE-302
- **Severity:** error
- **Precision:** medium
- **Languages:** php, python, r

## What it reports

Auth/role decision reads client-controlled fields: if-condition on
cookie value (req$HTTP_COOKIE, request.cookies['role'],
$_COOKIE['admin']), hidden form field, query param named
admin/role/is_admin/user_id, or header X-User/X-Role, without
signature verification. Checked here: php, python, r.

## Reported

```
if ($_COOKIE['admin'] == '1') show_admin();
```

## Not reported

```
if (is_admin($_SESSION['uid'])) show_admin();
```

## Suppress it

Put `rcanary: ignore RC4070` in a comment on the line, or on the line above.

