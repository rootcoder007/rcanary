# RC1001: Untrusted input reaches a shell command

- **Rule:** `RC1001`
- **Slug:** `command-injection`
- **CWE:** CWE-78, CWE-76, CWE-77, CWE-141, CWE-146
- **Severity:** error
- **Precision:** high
- **Languages:** r, python, javascript, typescript, java, php, go

## What it reports

A value derived from commandArgs(), an environment variable or console
input is passed to system(), system2(), shell() or pipe().

## Reported

```
system(commandArgs(TRUE)[1])
```

## Not reported

```
system2("echo", shQuote(commandArgs(TRUE)[1]))
```

## Suppress it

Put `rcanary: ignore RC1001` in a comment on the line, or on the line above.

