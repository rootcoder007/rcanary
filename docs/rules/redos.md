# RC1016: Request data controls a regular expression

- **Rule:** `RC1016`
- **Slug:** `redos`
- **CWE:** CWE-1333
- **Severity:** warning
- **Precision:** medium

## What it reports

The pattern passed to grepl(), gsub() or stringr comes from request data, so a crafted pattern can backtrack catastrophically.

## Suppress it

```r
# rcanary: ignore RC1016
...
```

```r
... # rcanary: ignore
```

Prefer a sanitizer or a validation call over a suppression.

