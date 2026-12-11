# RC4217: Data Access Operations Outside of Expected Data Manager Component

- **Rule:** `RC4217`
- **Slug:** `data-access-outside-manager`
- **CWE:** CWE-1057
- **Severity:** note
- **Precision:** low
- **Languages:** r

## What it reports

config names the data-manager module; flag DB access calls
(DBI::dbGetQuery/dbExecute, sqlite3_exec, cursor.execute, JDBC
executeQuery, ORM session) in files outside that module Checked here:
r.

## Reported

```
p <- ggplot(DBI::dbGetQuery(con, "SELECT * FROM t"), aes(x, y))
```

## Not reported

```
p <- ggplot(load_items(), aes(x, y))
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC4217` in a comment on the line, or on the line above.

