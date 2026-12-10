# RC4233: Insufficient Documentation of Error Handling Techniques

- **Rule:** `RC4233`
- **Slug:** `undocumented-errors`
- **CWE:** CWE-1118
- **Severity:** note
- **Precision:** low
- **Languages:** r

## What it reports

functions that raise (stop()/abort()/rlang::abort, raise, throw) where
the doc block has no section on conditions/errors (@section Errors,
Raises:, @throws) Checked here: r.

## Reported

```
#' Read file
rd <- function(p) if (!file.exists(p)) stop("missing")
```

## Not reported

```
#' Read file
#' @section Errors: signals an error when p does not exist.
rd <- function(p) if (!file.exists(p)) stop("missing")
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC4233` in a comment on the line, or on the line above.

