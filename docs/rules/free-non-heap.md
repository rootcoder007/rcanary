# RC5089: Free of Memory not on the Heap

- **Rule:** `RC5089`
- **Slug:** `free-non-heap`
- **CWE:** CWE-590
- **Severity:** error
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

free()/delete/Free()/R_Free() on: &var, a local array name, a string
literal, or a pointer assigned in the same function from R_alloc,
REAL/INTEGER/LOGICAL/RAW/CHAR/DATAPTR, Rf_allocVector, alloca, a stack
array, or a C++ new-ed pointer (delete/free mismatch); new[] freed
with delete. Checked here: c, cpp.

## Reported

```
double *x = REAL(v); free(x);
```

## Not reported

```
double *x = (double *) R_Calloc(n, double); R_Free(x);
```

## Suppress it

Put `rkanary: ignore RC5089` in a comment on the line, or on the line above.

