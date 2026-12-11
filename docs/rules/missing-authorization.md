# RC4066: Improper Authorization

- **Rule:** `RC4066`
- **Slug:** `missing-authorization`
- **CWE:** CWE-285, CWE-862
- **Severity:** warning
- **Precision:** low
- **Languages:** python, java

## What it reports

aggregate: route handlers that read an object id from request params
and query/fetch it without any reference to the current user/session
in the handler (IDOR shape, 639), plus @PermitAll / AllowAny /
permitAll() on non-public paths. Checked here: python, java.

## Reported

```
@app.get("/doc/<id>")
def d(id):
    return Doc.get(id)
```

## Not reported

```
@app.get("/doc/<id>")
@login_required
def d(id):
    return Doc.get(id, owner=current_user.id)
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC4066` in a comment on the line, or on the line above.

