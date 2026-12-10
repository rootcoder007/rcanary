# RC6003: Not Using Password Aging

- **Rule:** `RC6003`
- **Slug:** `no-password-aging`
- **CWE:** CWE-262
- **Severity:** note
- **Precision:** low
- **Languages:** text, ini

## What it reports

Config/key presence: application with a user/password model
(password_hash, set_password, User model) but no expiry setting
(PASS_MAX_DAYS, passwordPolicy maxAge, password_expiry/
PASSWORD_EXPIRY_DAYS, AUTH_PASSWORD_VALIDATORS age) anywhere in the
repo. Checked here: text, ini.

## Reported

```
PASS_MAX_DAYS 99999
```

## Not reported

```
PASS_MAX_DAYS 90
```

## Suppress it

Put `rcanary: ignore RC6003` in a comment on the line, or on the line above.

