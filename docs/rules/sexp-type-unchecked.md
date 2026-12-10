# RC5143: Access of Resource Using Incompatible Type

- **Rule:** `RC5143`
- **Slug:** `sexp-type-unchecked`
- **CWE:** CWE-843, CWE-1287
- **Severity:** error
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

R C API:
INTEGER()/REAL()/LOGICAL()/RAW()/CHAR()/STRING_ELT()/VECTOR_ELT() on a
.Call argument with no TYPEOF/isReal/isInteger check or coerceVector
on the path; C/C++ reinterpret/void* casts between unrelated struct
types; union read of a member other than last written Checked here: c,
cpp.

## Reported

```
double *x = REAL(arg);
```

## Not reported

```
if (!isReal(arg)) Rf_error("arg must be double"); double *x = REAL(arg);
```

## Suppress it

Put `rcanary: ignore RC5143` in a comment on the line, or on the line above.

