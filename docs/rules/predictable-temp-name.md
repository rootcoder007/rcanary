# RC3006: mktemp() creates a predictable temporary name

- **Rule:** `RC3006`
- **Slug:** `predictable-temp-name`
- **CWE:** CWE-377
- **Severity:** warning
- **Precision:** high

## What it reports

mktemp() or tmpnam() returns a predictable name; use mkstemp() or a platform temporary file API.

## Suppress it

```r
# rcanary: ignore RC3006
...
```

```r
... # rcanary: ignore
```

Prefer a sanitizer or a validation call over a suppression.

