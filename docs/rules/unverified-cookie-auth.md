# RC4136: Reliance on Cookies without Validation and Integrity Checking

- **Rule:** `RC4136`
- **Slug:** `unverified-cookie-auth`
- **CWE:** CWE-565, CWE-642
- **Severity:** warning
- **Precision:** low
- **Languages:** r, python, javascript, typescript, php, java

## What it reports

Taint: cookie values (req$cookies, req$HTTP_COOKIE,
session$request$HTTP_COOKIE, Flask request.cookies, Express
req.cookies, $_COOKIE, getCookies()) reach an if() condition guarding
privilege/auth without passing through a signature/MAC/JWT verifier
(jose::jwt_decode_hmac, sodium, openssl::sha256 compare, signed-cookie
APIs). Checked here: r, python, javascript, typescript, php, java.

## Reported

```
if (identical(req$cookies$role, "admin")) admin_view()
```

## Not reported

```
if (identical(session_role(req), "admin")) admin_view()
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC4136` in a comment on the line, or on the line above.

