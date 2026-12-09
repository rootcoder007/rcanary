# RC1010: TLS certificate verification is disabled

- **Rule:** `RC1010`
- **Slug:** `tls-verification-off`
- **CWE:** CWE-295
- **Severity:** error
- **Precision:** high

## What it reports

ssl_verifypeer or ssl_verifyhost is set to 0, which disables certificate validation for the request.

## Suppress it

```r
# rcanary: ignore RC1010
...
```

```r
... # rcanary: ignore
```

Prefer a sanitizer or a validation call over a suppression.

