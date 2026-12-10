# RC2003: attach() modifies the search path

- **Rule:** `RC2003`
- **Slug:** `attach-in-package`
- **CWE:** CWE-710
- **Severity:** warning
- **Precision:** high
- **Languages:** r

## What it reports

attach() puts a data frame or environment on the search path and
shadows names.

## Reported

```
f <- function(d) attach(d)
```

## Not reported

```
f <- function(d) with(d, a + b)
```

## Suppress it

Put `rcanary: ignore RC2003` in a comment on the line, or on the line above.

