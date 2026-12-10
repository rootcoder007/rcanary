# RC4620: Detection of Error Condition Without Action

- **Rule:** `RC4620`
- **Slug:** `swallowed-error`
- **CWE:** CWE-390, CWE-755
- **Severity:** note
- **Precision:** medium
- **Languages:** r, cpp

## What it reports

R: tryCatch(..., error = function(e) NULL/NA/{}/invisible()) or
try(expr, silent = TRUE) whose value is discarded and not passed to
inherits(..., "try-error"); also
suppressWarnings(suppressMessages(...)) wrapping an error-handled
call; C/C++: catch (...) { } or catch (const std::exception&) { } with
empty body Checked here: r, cpp.

## Reported

```
res <- tryCatch(dbExecute(con, sql), error = function(e) NULL)
```

## Not reported

```
res <- tryCatch(dbExecute(con, sql), error = function(e) stop("insert failed: ", conditionMessage(e), call. = FALSE))
```

## Suppress it

Put `rcanary: ignore RC4620` in a comment on the line, or on the line above.

