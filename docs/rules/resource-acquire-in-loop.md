# RC4213: Excessive Platform Resource Consumption within a Loop

- **Rule:** `RC4213`
- **Slug:** `resource-acquire-in-loop`
- **CWE:** CWE-1050
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, python, c, cpp

## What it reports

resource-acquiring call inside loop body or condition without release
in the same iteration: dbConnect, file(), url(), socketConnection,
fopen, open(), socket(), new Socket, pthread_mutex_init, session
creation Checked here: r, python, c, cpp.

## Reported

```
for (f in fs) { con <- DBI::dbConnect(RSQLite::SQLite(), db); x[[f]] <- DBI::dbReadTable(con, f) }
```

## Not reported

```
con <- DBI::dbConnect(RSQLite::SQLite(), db); for (f in fs) { x[[f]] <- DBI::dbReadTable(con, f) }
```

## Suppress it

Put `rkanary: ignore RC4213` in a comment on the line, or on the line above.

