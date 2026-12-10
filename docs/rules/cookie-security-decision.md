# RC4179: Reliance on Cookies without Validation and Integrity Checking in a Security Decision

- **Rule:** `RC4179`
- **Slug:** `cookie-security-decision`
- **CWE:** CWE-784, CWE-807
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, python, php, javascript, typescript

## What it reports

branch condition guarding a privileged action reads a raw cookie value
(req$cookies$x, req$HTTP_COOKIE, request.COOKIES[], req.cookies.x,
$_COOKIE[]) compared to a literal, with no signature/session
verification call (jose/jwt verify, signed cookie unsign, session
lookup) Checked here: r, python, php, javascript, typescript.

## Reported

```
if (req$cookies$role == "admin") delete_all()
```

## Not reported

```
if (identical(verified_role(req), "admin")) delete_all()
```

## Suppress it

Put `rcanary: ignore RC4179` in a comment on the line, or on the line above.

