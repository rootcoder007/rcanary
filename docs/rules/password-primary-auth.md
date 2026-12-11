# RC6011: Use of Password System for Primary Authentication

- **Rule:** `RC6011`
- **Slug:** `password-primary-auth`
- **CWE:** CWE-309
- **Severity:** note
- **Precision:** low
- **Languages:** python

## What it reports

Primary auth uses a locally stored password
(password_hash/check_password/bcrypt in login route) with no
SSO/OIDC/WebAuthn/key-based alternative in dependencies (authlib,
passport-openidconnect, spring-security-oauth2, webauthn). Checked
here: python.

## Reported

```
def login(u, p):
    return bcrypt.checkpw(p, stored[u])
```

## Not reported

```
def login(token):
    return oidc.verify(token)
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC6011` in a comment on the line, or on the line above.

