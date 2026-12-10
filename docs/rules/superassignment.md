# RC2004: <<- assigns outside the current scope

- **Rule:** `RC2004`
- **Slug:** `superassignment`
- **CWE:** CWE-710
- **Severity:** note
- **Precision:** high
- **Languages:** r

## What it reports

<<- writes to a variable in an enclosing environment, which makes
behaviour depend on call order.

## Reported

```
f <- function() counter <<- 1
```

## Not reported

```
f <- function() counter <- 1
```

## Suppress it

Put `rcanary: ignore RC2004` in a comment on the line, or on the line above.

