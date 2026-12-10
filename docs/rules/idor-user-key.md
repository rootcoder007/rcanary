# RC4150: Authorization Bypass Through User-Controlled Key

- **Rule:** `RC4150`
- **Slug:** `idor-user-key`
- **CWE:** CWE-639
- **Severity:** warning
- **Precision:** low
- **Languages:** r, python

## What it reports

taint: request identifier (req$args$id, input$id, request.args["id"],
req.params.id) -> DB query key or file lookup (dbGetQuery/dbExecute
WHERE id, ORM get(id)) where the query/guard never references the
session user (session$user, req$user, current_user, owner/user_id
column) Checked here: r, python.

## Reported

```
dbGetQuery(con, "SELECT * FROM docs WHERE id = ?", list(req$args$id))
```

## Not reported

```
dbGetQuery(con, "SELECT * FROM docs WHERE id = ? AND owner = ?", list(req$args$id, req$user))
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC4150` in a comment on the line, or on the line above.

