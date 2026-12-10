# RC6816: Excessive Execution of Sequential Searches of Data Resource

- **Rule:** `RC6816`
- **Slug:** `sql-nonsargable-predicate`
- **CWE:** CWE-1067
- **Severity:** note
- **Precision:** medium
- **Languages:** sql, r, python, java

## What it reports

WHERE/JOIN predicates that cannot use an index: leading-wildcard LIKE
'%x', function applied to the column (LOWER(col)=, CAST(col)), OR
across different columns; plus columns filtered on that have no CREATE
INDEX in scanned migrations Checked here: sql, r, python, java.

## Reported

```
SELECT * FROM users WHERE LOWER(email) = ?;
```

## Not reported

```
SELECT * FROM users WHERE email_lower = ?;
```

## Suppress it

Put `rcanary: ignore RC6816` in a comment on the line, or on the line above.

