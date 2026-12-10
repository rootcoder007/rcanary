# RC6813: Excessive Data Query Operations in a Large Data Table

- **Rule:** `RC6813`
- **Slug:** `sql-excessive-joins`
- **CWE:** CWE-1049
- **Severity:** note
- **Precision:** low
- **Languages:** r, python, java, sql

## What it reports

parse SQL string literals passed to
DBI::dbGetQuery/dbExecute/cursor.execute/JDBC and .sql files; count
JOIN + nested SELECT; flag > 5 Checked here: r, python, java, sql.

## Reported

```
dbGetQuery(con, "SELECT * FROM a JOIN b ON a.id = b.id JOIN c ON c.id = b.id JOIN d ON d.id = c.id JOIN e ON e.id = d.id JOIN f ON f.id = e.id JOIN g ON g.id = f.id")
```

## Not reported

```
dbGetQuery(con, "SELECT * FROM a JOIN b ON a.id = b.id")
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC6813` in a comment on the line, or on the line above.

