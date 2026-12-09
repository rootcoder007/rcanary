# RC1014: Request data is rendered as HTML

- **Rule:** `RC1014`
- **Slug:** `shiny-xss`
- **CWE:** CWE-79
- **Severity:** error
- **Precision:** medium

## What it reports

shiny::HTML() or htmltools::HTML() renders data from a request without escaping, which is cross-site scripting.

## Suppress it

```r
# rcanary: ignore RC1014
...
```

```r
... # rcanary: ignore
```

Prefer a sanitizer or a validation call over a suppression.

