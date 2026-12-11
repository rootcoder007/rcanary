# RC2002: library() or require() used inside a package

- **Rule:** `RC2002`
- **Slug:** `library-in-package`
- **CWE:** CWE-710
- **Severity:** note
- **Precision:** high
- **Languages:** r

## What it reports

library() or require() inside package code attaches a package that
DESCRIPTION does not declare.

## Reported

```
f <- function() library(dplyr)
```

## Not reported

```
f <- function() dplyr::filter(x, y)
```

## Suppress it

Put `rkanary: ignore RC2002` in a comment on the line, or on the line above.

