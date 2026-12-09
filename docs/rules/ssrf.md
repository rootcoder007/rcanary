# RC1015: Request data controls an outbound URL

- **Rule:** `RC1015`
- **Slug:** `ssrf`
- **CWE:** CWE-918
- **Severity:** error
- **Precision:** medium

## What it reports

The URL passed to httr or curl comes from request data, so the server can be made to reach internal addresses.

## Suppress it

```r
# rcanary: ignore RC1015
...
```

```r
... # rcanary: ignore
```

Prefer a sanitizer or a validation call over a suppression.

