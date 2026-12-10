# RC4262: Authorization Bypass Through User-Controlled SQL Primary Key

- **Rule:** `RC4262`
- **Slug:** `sql-pk-idor`
- **CWE:** CWE-566
- **Severity:** warning
- **Precision:** low
- **Languages:** r

## What it reports

Taint: request-derived value bound as the sole predicate of a
primary-key lookup (WHERE id = ?/:id, findById(x), dbGetQuery(...,
params=list(input$id))) with no second predicate on an
owner/user/tenant column and no authz call in the handler. Checked
here: r.

## Reported

```
dbGetQuery(con, "SELECT * FROM acct WHERE id = ?", params = list(input$acct))
```

## Not reported

```
dbGetQuery(con, "SELECT * FROM acct WHERE id = ? AND owner = ?", params = list(input$acct, session$user))
```

## Suppress it

Put `rcanary: ignore RC4262` in a comment on the line, or on the line above.

