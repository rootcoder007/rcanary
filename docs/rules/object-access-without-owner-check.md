# RC4195: Incorrect Authorization

- **Rule:** `RC4195`
- **Slug:** `object-access-without-owner-check`
- **CWE:** CWE-863
- **Severity:** warning
- **Precision:** low
- **Languages:** r

## What it reports

authorization that checks the wrong thing: authentication-only guard
(!is.null(user)) before admin sinks, role taken from request, ||
between required checks, object fetched by request id with no
owner/tenant filter (IDOR) Checked here: r.

## Reported

```
dbGetQuery(con, "SELECT * FROM docs WHERE id=?", list(req$args$id))
```

## Not reported

```
dbGetQuery(con, "SELECT * FROM docs WHERE id=? AND owner=?", list(req$args$id, req$user))
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC4195` in a comment on the line, or on the line above.

