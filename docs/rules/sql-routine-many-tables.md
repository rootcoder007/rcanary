# RC6828: Non-SQL Invokable Control Element with Excessive Number of Data Resource Accesses

- **Rule:** `RC6828`
- **Slug:** `sql-routine-many-tables`
- **CWE:** CWE-1073
- **Severity:** note
- **Precision:** low
- **Languages:** sql

## What it reports

CREATE PROCEDURE/FUNCTION/TRIGGER body referencing more distinct
tables/views (FROM/JOIN/INTO/UPDATE targets) than a configurable
threshold (default 7). Checked here: sql.

## Reported

```
CREATE PROCEDURE p AS SELECT * FROM a JOIN b ON 1=1 JOIN c ON 1=1 JOIN d ON 1=1 JOIN e ON 1=1 JOIN f ON 1=1 JOIN g ON 1=1 JOIN h ON 1=1;
```

## Not reported

```
CREATE PROCEDURE p AS SELECT * FROM a JOIN b ON 1=1;
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC6828` in a comment on the line, or on the line above.

