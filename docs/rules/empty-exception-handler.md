# RC4220: Empty Exception Block

- **Rule:** `RC4220`
- **Slug:** `empty-exception-handler`
- **CWE:** CWE-1069
- **Severity:** warning
- **Precision:** high
- **Languages:** r, cpp, java, javascript, typescript, csharp, python

## What it reports

exception handler with empty body: R tryCatch(..., error = function(e)
{} / NULL / invisible()); try(expr, silent = TRUE) whose result is
discarded; C++/Java/JS `catch (...) {}`; Python `except: pass` Checked
here: r, cpp, java, javascript, typescript, csharp, python.

## Reported

```
tryCatch(write_out(x), error = function(e) {})
```

## Not reported

```
tryCatch(write_out(x), error = function(e) warning("write failed: ", conditionMessage(e)))
```

## Suppress it

Put `rcanary: ignore RC4220` in a comment on the line, or on the line above.

