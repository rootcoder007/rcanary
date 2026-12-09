# RC2003: attach() modifies the search path

- **Rule:** `RC2003`
- **Slug:** `attach-in-package`
- **CWE:** CWE-710
- **Severity:** warning
- **Precision:** high

## What it reports

attach() puts a data frame or environment on the search path and shadows names.

## Suppress it

```r
# rcanary: ignore RC2003
...
```

```r
... # rcanary: ignore
```

Prefer a sanitizer or a validation call over a suppression.

