# RC2001: setwd() changes global state

- **Rule:** `RC2001`
- **Slug:** `setwd-in-package`
- **CWE:** CWE-668
- **Severity:** note
- **Precision:** high
- **Languages:** r

## What it reports

setwd() inside package code changes the process working directory and
breaks other code.

## Reported

```
f <- function() setwd("/tmp")
```

## Not reported

```
f <- function() withr::with_dir("/tmp", run())
```

## Suppress it

Put `rkanary: ignore RC2001` in a comment on the line, or on the line above.

