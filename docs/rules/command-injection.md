# RQ1001: Untrusted input reaches a shell command

- **Rule:** `RQ1001`
- **Slug:** `command-injection`
- **CWE:** CWE-78
- **Severity:** error
- **Precision:** high

## What it reports

A value derived from commandArgs(), an environment variable or console input is passed to system(), system2(), shell() or pipe().

## Suppress it

```r
# quarry: ignore RQ1001
...
```

```r
... # quarry: ignore
```

Prefer a sanitizer or a validation call over a suppression.

