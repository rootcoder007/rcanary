# RC4230: Incomplete I/O Documentation

- **Rule:** `RC4230`
- **Slug:** `undocumented-io`
- **CWE:** CWE-1111
- **Severity:** note
- **Precision:** high
- **Languages:** r

## What it reports

exported functions whose docs lack an input/output description: R Rd
without \value or missing \item for a formal; Python public def
without Args/Returns docstring; C public header function without
Doxygen @param/@return Checked here: r.

## Reported

```
#' Fit model
#' @param x data
#' @export
fit <- function(x) x
```

## Not reported

```
#' Fit model
#' @param x data
#' @return The fitted model.
#' @export
fit <- function(x) x
```

## Suppress it

Put `rcanary: ignore RC4230` in a comment on the line, or on the line above.

