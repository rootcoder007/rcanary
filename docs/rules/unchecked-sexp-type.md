# RC5107: Function Call With Incorrect Argument Type

- **Rule:** `RC5107`
- **Slug:** `unchecked-sexp-type`
- **CWE:** CWE-686
- **Severity:** error
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

C API: REAL()/INTEGER()/LOGICAL()/CHAR()/STRING_ELT on a .Call SEXP
argument with no TYPEOF/isReal/isInteger check or
coerceVector/Rf_asReal before it; printf %d with long/size_t/R_xlen_t
(use %td/%zu or cast); R: .Call passing an argument not wrapped in
as.double()/as.integer() Checked here: c, cpp.

## Reported

```
SEXP f(SEXP x) { double *p = REAL(x); return x; }
```

## Not reported

```
SEXP f(SEXP x) { if (TYPEOF(x) != REALSXP) Rf_error("x must be double"); double *p = REAL(x); return x; }
```

## Suppress it

Put `rkanary: ignore RC5107` in a comment on the line, or on the line above.

