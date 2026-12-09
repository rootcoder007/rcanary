# RC1013: A file is made world-writable

- **Rule:** `RC1013`
- **Slug:** `world-writable`
- **CWE:** CWE-732
- **Severity:** warning
- **Precision:** high

## What it reports

Sys.chmod() sets mode 0777, so every local user can write the file.

## Suppress it

```r
# rcanary: ignore RC1013
...
```

```r
... # rcanary: ignore
```

Prefer a sanitizer or a validation call over a suppression.

