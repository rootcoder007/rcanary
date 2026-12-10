# RC4130: Missing Standardized Error Handling Mechanism

- **Rule:** `RC4130`
- **Slug:** `inconsistent-error-handling`
- **CWE:** CWE-544
- **Severity:** note
- **Precision:** low
- **Languages:** r, python

## What it reports

Inconsistency report per package: R functions that both signal errors
and return sentinel values on failure (return(NULL)/NA/-1 inside
tryCatch error handlers), try(silent = TRUE) results not inspected,
error = function(e) NULL handlers; mixed
stop()/rlang::abort()/cli::cli_abort() styles; C mixing Rf_error with
integer return codes in .Call entry points. Checked here: r, python.

## Reported

```
res <- tryCatch(fetch(u), error = function(e) NULL)
```

## Not reported

```
res <- tryCatch(fetch(u), error = function(e) stop("fetch failed: ", conditionMessage(e), call. = FALSE))
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC4130` in a comment on the line, or on the line above.

