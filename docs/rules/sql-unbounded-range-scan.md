# RC6818: Excessive Index Range Scan for a Data Resource

- **Rule:** `RC6818`
- **Slug:** `sql-unbounded-range-scan`
- **CWE:** CWE-1094
- **Severity:** note
- **Precision:** low
- **Languages:** sql, r, python, java

## What it reports

range predicate (BETWEEN, <, >, LIKE 'x%') on a column with no
LIMIT/pagination and no other selective equality predicate Checked
here: sql, r, python, java.

## Reported

```
SELECT * FROM events WHERE ts > ?;
```

## Not reported

```
SELECT id FROM events WHERE ts > ? ORDER BY ts LIMIT 100;
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC6818` in a comment on the line, or on the line above.

