# RC6008: Missing Critical Step in Authentication

- **Rule:** `RC6008`
- **Slug:** `auth-step-skipped`
- **CWE:** CWE-304
- **Severity:** error
- **Precision:** high
- **Languages:** python, javascript, typescript, go

## What it reports

Verification steps skipped: jwt.decode(verify=False / options
verify_signature False), algorithms=['none'] accepted, JWT decode
without audience/issuer args where library defaults skip them, OAuth
callback not comparing state parameter. Checked here: python,
javascript, typescript, go.

## Reported

```
jwt.decode(t, options={"verify_signature": False})
```

## Not reported

```
jwt.decode(t, key, algorithms=["HS256"], audience="app")
```

## Suppress it

Put `rkanary: ignore RC6008` in a comment on the line, or on the line above.

