# RQ1003: Untrusted input is interpolated into SQL

- **Rule:** `RQ1003`
- **Slug:** `sql-injection`
- **CWE:** CWE-89
- **Severity:** error
- **Precision:** high

## What it reports

A value derived from an untrusted source is concatenated into a statement passed to a DBI query function.

## Suppress it

```r
# quarry: ignore RQ1003
...
```

```r
... # quarry: ignore
```

Prefer a sanitizer or a validation call over a suppression.

