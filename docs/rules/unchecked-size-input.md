# RC5164: Improper Validation of Specified Quantity in Input

- **Rule:** `RC5164`
- **Slug:** `unchecked-size-input`
- **CWE:** CWE-1284
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp, r

## What it reports

Taint: untrusted quantity (asInteger/INTEGER(x)[0]/REAL(x)[0] of .Call
args, fread/recv counts, commandArgs, request data) reaching
malloc/calloc/R_alloc/allocVector/memcpy length or R
rep(times=)/numeric(n)/vector(length=)/seq_len() with no comparison
against a bound on the path. Checked here: c, cpp, r.

## Reported

```
SEXP out = PROTECT(allocVector(REALSXP, asInteger(n)));
```

## Not reported

```
int k = asInteger(n); if (k == NA_INTEGER || k < 0 || k > 1e7) Rf_error("n out of range"); SEXP out = PROTECT(allocVector(REALSXP, k));
```

## Suppress it

Put `rcanary: ignore RC5164` in a comment on the line, or on the line above.

