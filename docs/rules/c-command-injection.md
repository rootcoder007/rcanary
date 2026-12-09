# RC3005: system() runs a non-literal command

- **Rule:** `RC3005`
- **Slug:** `c-command-injection`
- **CWE:** CWE-78
- **Severity:** error
- **Precision:** medium

## What it reports

system() or popen() is called with a command that is not a literal, so the data reaches a shell.

## Suppress it

```r
# rcanary: ignore RC3005
...
```

```r
... # rcanary: ignore
```

Prefer a sanitizer or a validation call over a suppression.

