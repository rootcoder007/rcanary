# RC4061: Empty Password in Configuration File

- **Rule:** `RC4061`
- **Slug:** `empty-password`
- **CWE:** CWE-258
- **Severity:** warning
- **Precision:** high
- **Languages:** r, python

## What it reports

Call argument named password/pwd/passwd/pass (DBI::dbConnect,
httr::authenticate, RPostgres, odbc, mongolite URL) with the literal
"". Checked here: r, python.

## Reported

```
dbConnect(RPostgres::Postgres(), user = "app", password = "")
```

## Not reported

```
dbConnect(RPostgres::Postgres(), user = "app", password = Sys.getenv("PGPASSWORD"))
```

## Suppress it

Put `rkanary: ignore RC4061` in a comment on the line, or on the line above.

