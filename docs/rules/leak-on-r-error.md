# RC5060: Missing Release of Memory after Effective Lifetime

- **Rule:** `RC5060`
- **Slug:** `leak-on-r-error`
- **CWE:** CWE-401
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

C: malloc/calloc/realloc/strdup/R_Calloc assigned to a local, then a
call to Rf_error/error/Rcpp::stop/R_CheckUserInterrupt (longjmp/throw)
before the matching free/R_Free in the same function, or no free and
the pointer is not returned/stored Checked here: c, cpp.

## Reported

```
double *b = malloc(n * sizeof *b); if (bad) Rf_error("bad input"); free(b);
```

## Not reported

```
double *b = (double *) R_alloc(n, sizeof *b); if (bad) Rf_error("bad input");
```

## Suppress it

Put `rkanary: ignore RC5060` in a comment on the line, or on the line above.

