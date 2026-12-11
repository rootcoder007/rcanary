# RC4218: Excessive Number of Inefficient Server-Side Data Accesses

- **Rule:** `RC4218`
- **Slug:** `db-query-in-loop`
- **CWE:** CWE-1060
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, python

## What it reports

DB query call (DBI::dbGetQuery/dbSendQuery, cursor.execute,
executeQuery, ORM get) inside a loop or lapply/sapply/map body whose
SQL depends on the loop variable (N+1 pattern) Checked here: r,
python.

## Reported

```
for (id in ids) rows[[id]] <- dbGetQuery(con, "SELECT * FROM t WHERE id = ?", params = list(id))
```

## Not reported

```
rows <- dbGetQuery(con, "SELECT * FROM t WHERE id IN (SELECT value FROM json_each(?))", params = list(jsonlite::toJSON(ids)))
```

## Suppress it

Put `rkanary: ignore RC4218` in a comment on the line, or on the line above.

