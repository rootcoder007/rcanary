# RQ2004: <<- assigns outside the current scope

- **Rule:** `RQ2004`
- **Slug:** `superassignment`
- **CWE:** CWE-710
- **Severity:** note
- **Precision:** high

## What it reports

<<- writes to a variable in an enclosing environment, which makes behaviour depend on call order.

## Suppress it

```r
# quarry: ignore RQ2004
...
```

```r
... # quarry: ignore
```

Prefer a sanitizer or a validation call over a suppression.

