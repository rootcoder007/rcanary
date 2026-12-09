# RC1006: A credential is hardcoded

- **Rule:** `RC1006`
- **Slug:** `hardcoded-secret`
- **CWE:** CWE-798
- **Severity:** error
- **Precision:** medium

## What it reports

A string literal that looks like a credential is assigned to a name such as password, token or api_key.

## Suppress it

```r
# rcanary: ignore RC1006
...
```

```r
... # rcanary: ignore
```

Prefer a sanitizer or a validation call over a suppression.

