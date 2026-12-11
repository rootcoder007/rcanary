# RC4621: Declaration of Catch for Generic Exception

- **Rule:** `RC4621`
- **Slug:** `catch-all-exception`
- **CWE:** CWE-396
- **Severity:** note
- **Precision:** medium
- **Languages:** cpp, r

## What it reports

C++: catch (...) whose body neither rethrows (throw;) nor converts to
an R error (Rf_error/Rcpp::stop/forward_exception_to_r) and is not the
BEGIN_RCPP/END_RCPP macro; R: tryCatch(..., condition = h) or
withCallingHandlers(condition =) that does not re-signal (also traps
interrupts) Checked here: cpp, r.

## Reported

```
try { f(); } catch (...) { return R_NilValue; }
```

## Not reported

```
try { f(); } catch (std::exception& e) { Rcpp::stop(e.what()); }
```

## Suppress it

Put `rkanary: ignore RC4621` in a comment on the line, or on the line above.

