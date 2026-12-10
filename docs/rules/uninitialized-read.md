# RC5144: Use of Uninitialized Resource

- **Rule:** `RC5144`
- **Slug:** `uninitialized-read`
- **CWE:** CWE-908
- **Severity:** error
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

read of local/struct/array or malloc/allocVector storage before any
write on a CFG path; allocVector() result returned with elements not
set on all paths Checked here: c, cpp.

## Reported

```
SEXP r = PROTECT(allocVector(REALSXP, n)); if (k) REAL(r)[0] = 1; UNPROTECT(1); return r;
```

## Not reported

```
SEXP r = PROTECT(allocVector(REALSXP, n)); memset(REAL(r), 0, n * sizeof(double)); if (k) REAL(r)[0] = 1; UNPROTECT(1); return r;
```

## Suppress it

Put `rcanary: ignore RC5144` in a comment on the line, or on the line above.

