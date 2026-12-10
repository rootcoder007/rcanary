# RC5138: Premature Release of Resource During Expected Lifetime

- **Rule:** `RC5138`
- **Slug:** `premature-release`
- **CWE:** CWE-826
- **Severity:** error
- **Precision:** medium
- **Languages:** r

## What it reports

release while still in use: free/close/UNPROTECT followed by later use
or storage of the same object; R function that registers
on.exit(close(con)) and returns con Checked here: r.

## Reported

```
f <- function(p) {
  con <- file(p, "r"); on.exit(close(con))
  con
}
```

## Not reported

```
f <- function(p) {
  con <- file(p, "r"); on.exit(close(con))
  readLines(con)
}
```

## Suppress it

Put `rcanary: ignore RC5138` in a comment on the line, or on the line above.

