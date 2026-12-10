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

## Suppress it

Put `rcanary: ignore RC4217` in a comment on the line, or on the line above.

