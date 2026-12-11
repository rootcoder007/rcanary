# RC1003: Untrusted input is interpolated into SQL

- **Rule:** `RC1003`
- **Slug:** `sql-injection`
- **CWE:** CWE-89, CWE-149, CWE-151
- **Severity:** error
- **Precision:** high
- **Languages:** r, python, javascript, typescript, java, php, go

## What it reports

A value derived from an untrusted source is concatenated into a
statement passed to a DBI query function.

## Reported

```
DBI::dbGetQuery(con, paste0("SELECT * FROM t WHERE id = ", Sys.getenv("ID")))
```

## Not reported

```
DBI::dbGetQuery(con, "SELECT * FROM t WHERE id = ?", params = list(Sys.getenv("ID")))
```

## Suppress it

Put `rkanary: ignore RC1003` in a comment on the line, or on the line above.

