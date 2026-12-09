# RC1003: Untrusted input is interpolated into SQL

- **Rule:** `RC1003`
- **Slug:** `sql-injection`
- **CWE:** CWE-89
- **Severity:** error
- **Precision:** high

## What it reports

A value derived from an untrusted source is concatenated into a statement passed to a DBI query function.

## Suppress it

```r
# rcanary: ignore RC1003
...
```

```r
... # rcanary: ignore
```

Prefer a sanitizer or a validation call over a suppression.

