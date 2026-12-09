# RQ2003: attach() modifies the search path

- **Rule:** `RQ2003`
- **Slug:** `attach-in-package`
- **CWE:** CWE-710
- **Severity:** warning
- **Precision:** high

## What it reports

attach() puts a data frame or environment on the search path and shadows names.

## Suppress it

```r
# quarry: ignore RQ2003
...
```

```r
... # quarry: ignore
```

Prefer a sanitizer or a validation call over a suppression.

