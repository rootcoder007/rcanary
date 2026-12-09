# RC3002: strcpy() or strcat() writes without a bound

- **Rule:** `RC3002`
- **Slug:** `unbounded-copy`
- **CWE:** CWE-120
- **Severity:** warning
- **Precision:** medium

## What it reports

strcpy() and strcat() write without a bound; a longer source overflows the destination buffer.

## Suppress it

```r
# rcanary: ignore RC3002
...
```

```r
... # rcanary: ignore
```

Prefer a sanitizer or a validation call over a suppression.

