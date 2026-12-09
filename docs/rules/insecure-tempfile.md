# RC1012: A temporary file is created in a shared directory

- **Rule:** `RC1012`
- **Slug:** `insecure-tempfile`
- **CWE:** CWE-377
- **Severity:** warning
- **Precision:** high

## What it reports

tempfile() writes into a shared or attacker-controlled directory; use the default tempdir() or a directory with restrictive permissions.

## Suppress it

```r
# rcanary: ignore RC1012
...
```

```r
... # rcanary: ignore
```

Prefer a sanitizer or a validation call over a suppression.

