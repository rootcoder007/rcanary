# RC6005: Authentication Bypass by Alternate Name

- **Rule:** `RC6005`
- **Slug:** `auth-alternate-name`
- **CWE:** CWE-289
- **Severity:** warning
- **Precision:** low
- **Languages:** python, javascript, typescript

## What it reports

Auth decision on a name compared case-sensitively or un-normalised: if
path/username compared with == / startsWith / location prefix without
lower()/normalize()/realpath; nginx location ~ (case-sensitive)
protecting paths on case-insensitive backends. Checked here: python,
javascript, typescript.

## Reported

```
if path.startswith("/admin"): require_login()
```

## Not reported

```
if os.path.normpath(path).lower().startswith("/admin"): require_login()
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC6005` in a comment on the line, or on the line above.

