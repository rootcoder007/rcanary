# RC4045: Observable Response Discrepancy

- **Rule:** `RC4045`
- **Slug:** `login-user-enumeration`
- **CWE:** CWE-204
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, python, javascript, typescript, java, php, go

## What it reports

In one auth/login handler (function name matching
login|auth|signin|verify|reset), distinct failure literals for unknown
account vs wrong secret ("user not found"/"no such user"/"unknown
email" and "wrong password"/"incorrect password"), or distinct HTTP
status codes on the two branches Checked here: r, python, javascript,
typescript, java, php, go.

## Reported

```
if (is.null(u)) return(list(error = "user not found")); if (!ok) return(list(error = "wrong password"))
```

## Not reported

```
if (is.null(u) || !ok) return(list(error = "invalid credentials"))
```

## Suppress it

Put `rcanary: ignore RC4045` in a comment on the line, or on the line above.

