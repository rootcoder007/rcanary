# RC2002: library() or require() used inside a package

- **Rule:** `RC2002`
- **Slug:** `library-in-package`
- **CWE:** CWE-710
- **Severity:** note
- **Precision:** high

## What it reports

library() or require() inside package code attaches a package that DESCRIPTION does not declare.

## Suppress it

```r
# rcanary: ignore RC2002
...
```

```r
... # rcanary: ignore
```

Prefer a sanitizer or a validation call over a suppression.

