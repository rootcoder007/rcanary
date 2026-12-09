# RC3003: sprintf() writes without a bound

- **Rule:** `RC3003`
- **Slug:** `unbounded-sprintf`
- **CWE:** CWE-120
- **Severity:** warning
- **Precision:** medium

## What it reports

sprintf() writes without a bound; a longer formatted result overflows the destination buffer. Use snprintf().

## Suppress it

```r
# rcanary: ignore RC3003
...
```

```r
... # rcanary: ignore
```

Prefer a sanitizer or a validation call over a suppression.

