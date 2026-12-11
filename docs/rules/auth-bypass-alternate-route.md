# RC4067: Authentication Bypass Using an Alternate Path or Channel

- **Rule:** `RC4067`
- **Slug:** `auth-bypass-alternate-route`
- **CWE:** CWE-288
- **Severity:** warning
- **Precision:** low
- **Languages:** javascript, typescript

## What it reports

Route inventory: in a router where most routes are behind an auth
filter/middleware/decorator, list routes that are registered before
the auth middleware or on a second app/port without it; nginx location
blocks without auth_request when sibling locations have it. Checked
here: javascript, typescript.

## Reported

```
app.get("/api/v1/x", h); app.use(auth); app.get("/api/v2/x", h)
```

## Not reported

```
app.use(auth); app.get("/api/v1/x", h)
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC4067` in a comment on the line, or on the line above.

