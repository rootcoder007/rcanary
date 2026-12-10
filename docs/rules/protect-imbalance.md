# RC5147: Improper Update of Reference Count

- **Rule:** `RC5147`
- **Slug:** `protect-imbalance`
- **CWE:** CWE-911
- **Severity:** error
- **Precision:** low
- **Languages:** c, cpp

## What it reports

reference count imbalance: UNPROTECT(n) not matching PROTECT count on
each path, R_PreserveObject without R_ReleaseObject;
Py_INCREF/Py_DECREF imbalance, missing Py_DECREF on error path,
borrowed ref returned without INCREF Checked here: c, cpp.

## Reported

```
SEXP f(SEXP x) { SEXP a = PROTECT(allocVector(REALSXP, 1)); SEXP b = PROTECT(allocVector(REALSXP, 1)); UNPROTECT(1); return a; }
```

## Not reported

```
SEXP f(SEXP x) { SEXP a = PROTECT(allocVector(REALSXP, 1)); SEXP b = PROTECT(allocVector(REALSXP, 1)); UNPROTECT(2); return a; }
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC5147` in a comment on the line, or on the line above.

