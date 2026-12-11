# RC5061: Transmission of Private Resources into a New Sphere

- **Rule:** `RC5061`
- **Slug:** `resource-leak-sphere`
- **CWE:** CWE-402, CWE-619
- **Severity:** note
- **Precision:** medium
- **Languages:** r, python

## What it reports

Aggregate: fd-leak-to-child (CWE-403) plus dangling database
cursors/results (CWE-619): R DBI::dbSendQuery()/dbSendStatement()
result without dbClearResult() (direct or on.exit); Python cursor =
conn.cursor() not closed/with-managed; Java Statement/ResultSet not in
try-with-resources Checked here: r, python.

## Reported

```
res <- dbSendQuery(con, sql); dbFetch(res)
```

## Not reported

```
res <- dbSendQuery(con, sql); on.exit(dbClearResult(res)); dbFetch(res)
```

## Suppress it

Put `rkanary: ignore RC5061` in a comment on the line, or on the line above.

