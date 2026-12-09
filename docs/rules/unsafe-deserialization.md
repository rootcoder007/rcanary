# RC1005: Untrusted input is deserialized

- **Rule:** `RC1005`
- **Slug:** `unsafe-deserialization`
- **CWE:** CWE-502
- **Severity:** error
- **Precision:** medium

## What it reports

readRDS(), load() or unserialize() is called on a path derived from untrusted input.

## Suppress it

```r
# rcanary: ignore RC1005
...
```

```r
... # rcanary: ignore
```

Prefer a sanitizer or a validation call over a suppression.

