# RC3001: gets() reads without a bound

- **Rule:** `RC3001`
- **Slug:** `gets`
- **CWE:** CWE-242
- **Severity:** error
- **Precision:** high

## What it reports

gets() has no bound and was removed from C11; it cannot be used safely.

## Suppress it

```r
# rcanary: ignore RC3001
...
```

```r
... # rcanary: ignore
```

Prefer a sanitizer or a validation call over a suppression.

