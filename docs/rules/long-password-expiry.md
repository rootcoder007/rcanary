# RC7013: Password Aging with Long Expiration

- **Rule:** `RC7013`
- **Slug:** `long-password-expiry`
- **CWE:** CWE-263
- **Severity:** note
- **Precision:** medium
- **Languages:** yaml, ini, text, json

## What it reports

Config value: PASS_MAX_DAYS / pwdMaxAge / passwordPolicy maxAge /
password_expiry_days literal above a threshold (default 365 days,
configurable) or 99999. Checked here: yaml, ini, text, json.

## Reported

```
pwdMaxAge: 0
```

## Not reported

```
pwdMaxAge: 7776000
```

## Suppress it

Put `rcanary: ignore RC7013` in a comment on the line, or on the line above.

