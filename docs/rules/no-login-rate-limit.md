# RC6009: Improper Restriction of Excessive Authentication Attempts

- **Rule:** `RC6009`
- **Slug:** `no-login-rate-limit`
- **CWE:** CWE-307
- **Severity:** warning
- **Precision:** low
- **Languages:** javascript, typescript, python

## What it reports

Login handlers (route path login/signin/token/auth, or code calling
password_verify/check_password/bcrypt.compare) with no rate-limit
construct in the project: flask_limiter, express-rate-limit,
django-axes, Spring bucket4j, nginx limit_req on that location.
Checked here: javascript, typescript, python.

## Reported

```
app.post("/login", login)
```

## Not reported

```
app.post("/login", rateLimit({ windowMs: 60000, max: 5 }), login)
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC6009` in a comment on the line, or on the line above.

