# RC5117: Release of Invalid Pointer or Reference

- **Rule:** `RC5117`
- **Slug:** `free-invalid-pointer`
- **CWE:** CWE-763
- **Severity:** error
- **Precision:** high
- **Languages:** c, cpp

## What it reports

release of a pointer that was never heap-allocated by the matching
routine: free() of a local/static array, string literal, address-of
expression, CHAR()/REAL()/INTEGER()/DATAPTR() of an R object, getenv()
result; aggregate of free-offset-pointer (CWE-761), mismatched-dealloc
(CWE-762) Checked here: c, cpp.

## Reported

```
double *p = REAL(x); free(p);
```

## Not reported

```
/* R owns REAL(x); do not free it */
```

## Suppress it

Put `rcanary: ignore RC5117` in a comment on the line, or on the line above.

