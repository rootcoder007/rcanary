# RQ1007: A broken hash algorithm is used

- **Rule:** `RQ1007`
- **Slug:** `weak-hash`
- **CWE:** CWE-327
- **Severity:** warning
- **Precision:** high

## What it reports

digest(), tools::md5sum() or OpenSSL is used with MD5 or SHA-1.

## Suppress it

```r
# quarry: ignore RQ1007
...
```

```r
... # quarry: ignore
```

Prefer a sanitizer or a validation call over a suppression.

