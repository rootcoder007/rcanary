# RC7511: Data Access from Outside Expected Data Manager Component

- **Rule:** `RC7511`
- **Slug:** `data-access-bypasses-manager`
- **CWE:** CWE-1083
- **Severity:** note
- **Precision:** low
- **Languages:** repo

## What it reports

config names the data manager (DB/NoSQL/storage module); flag file I/O,
mongolite/redux/RSQLite/sqlite3/fopen calls on the managed store's
paths or connections outside that module Checked here: repo.

## Reported

```
==> R/db.R <==
orders <- function(con) DBI::dbGetQuery(con, "SELECT * FROM orders")
==> R/report.R <==
x <- DBI::dbGetQuery(con, "SELECT * FROM orders")
```

## Not reported

```
==> R/db.R <==
orders <- function(con) DBI::dbGetQuery(con, "SELECT * FROM orders")
==> R/report.R <==
x <- orders(con)
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC7511` in a comment on the line, or on the line above.

