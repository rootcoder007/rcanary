# RQ1002: Untrusted input is evaluated as R code

- **Rule:** `RQ1002`
- **Slug:** `eval-injection`
- **CWE:** CWE-95
- **Severity:** error
- **Precision:** high

## What it reports

A value derived from an untrusted source is passed to eval() or evalq(), allowing arbitrary code execution.

## Suppress it

```r
# quarry: ignore RQ1002
...
```

```r
... # quarry: ignore
```

Prefer a sanitizer or a validation call over a suppression.

