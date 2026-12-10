# RC6036: Improper External Identity Verification

- **Rule:** `RC6036`
- **Slug:** `unverified-external-identity`
- **CWE:** CWE-1470
- **Severity:** warning
- **Precision:** low
- **Languages:** javascript, typescript, python

## What it reports

Account creation/update handlers that set verified flags
(email_verified|phone_verified|verified) to true directly or copy them
from request data, or that bind an external identity (email/OAuth sub)
without a verification step. Checked here: javascript, typescript,
python.

## Reported

```
user.email_verified = req.body.email_verified
```

## Not reported

```
user.email_verified = await verifyEmailToken(req.body.token)
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC6036` in a comment on the line, or on the line above.

