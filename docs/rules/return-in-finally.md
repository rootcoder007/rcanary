# RC4139: Return Inside Finally Block

- **Rule:** `RC4139`
- **Slug:** `return-in-finally`
- **CWE:** CWE-584
- **Severity:** warning
- **Precision:** high
- **Languages:** r, java, javascript, typescript, csharp, python

## What it reports

R: return() inside tryCatch(finally = ...) or on.exit(return(...))
(overrides the error being unwound). Java/JS/C#: return/throw/break
inside a finally block. Python: return/break/continue inside finally.
Checked here: r, java, javascript, typescript, csharp, python.

## Reported

```
tryCatch(run(), finally = return(NULL))
```

## Not reported

```
tryCatch(run(), finally = close(con))
```

## Suppress it

Put `rcanary: ignore RC4139` in a comment on the line, or on the line above.

