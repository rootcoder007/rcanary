# RC1001: Untrusted input reaches a shell command

- **Rule:** `RC1001`
- **Slug:** `command-injection`
- **CWE:** CWE-78
- **Severity:** error
- **Precision:** high

## What it reports

A value derived from commandArgs(), an environment variable or console input is passed to system(), system2(), shell() or pipe().

## Suppress it

```r
# rcanary: ignore RC1001
...
```

```r
... # rcanary: ignore
```

Prefer a sanitizer or a validation call over a suppression.

