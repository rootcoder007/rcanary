# RC3004: printf() uses a non-literal format string

- **Rule:** `RC3004`
- **Slug:** `format-string`
- **CWE:** CWE-134
- **Severity:** error
- **Precision:** medium

## What it reports

printf() or Rprintf() is called with a format string that is not a literal, so format specifiers from the data are interpreted.

## Suppress it

```r
# rcanary: ignore RC3004
...
```

```r
... # rcanary: ignore
```

Prefer a sanitizer or a validation call over a suppression.

