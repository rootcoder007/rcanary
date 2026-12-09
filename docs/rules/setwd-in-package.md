# RQ2001: setwd() changes global state

- **Rule:** `RQ2001`
- **Slug:** `setwd-in-package`
- **CWE:** CWE-668
- **Severity:** note
- **Precision:** high

## What it reports

setwd() inside package code changes the process working directory and breaks other code.

## Suppress it

```r
# quarry: ignore RQ2001
...
```

```r
... # quarry: ignore
```

Prefer a sanitizer or a validation call over a suppression.

