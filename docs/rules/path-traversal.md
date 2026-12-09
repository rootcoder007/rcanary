# RQ1004: Untrusted input is used as a file path

- **Rule:** `RQ1004`
- **Slug:** `path-traversal`
- **CWE:** CWE-22
- **Severity:** warning
- **Precision:** medium

## What it reports

A value derived from an untrusted source is used as a path by a file function, allowing reads or writes outside the intended directory.

## Suppress it

```r
# quarry: ignore RQ1004
...
```

```r
... # quarry: ignore
```

Prefer a sanitizer or a validation call over a suppression.

