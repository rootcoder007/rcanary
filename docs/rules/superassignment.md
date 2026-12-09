# RC2004: <<- assigns outside the current scope

- **Rule:** `RC2004`
- **Slug:** `superassignment`
- **CWE:** CWE-710
- **Severity:** note
- **Precision:** high

## What it reports

<<- writes to a variable in an enclosing environment, which makes behaviour depend on call order.

## Suppress it

```r
# rcanary: ignore RC2004
...
```

```r
... # rcanary: ignore
```

Prefer a sanitizer or a validation call over a suppression.

