# RC5111: Incorrect Type Conversion or Cast

- **Rule:** `RC5111`
- **Slug:** `unsafe-pointer-cast`
- **CWE:** CWE-704
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

casts between incompatible pointer types: (int *)REAL(x), (double
*)INTEGER(x), char* buffer cast to struct*/wider type
(alignment/aliasing), function-pointer casts other than to DL_FUNC in
R_CallMethodDef, C-style casts or reinterpret_cast across unrelated
classes in C++, downcast via static_cast without dynamic type check;
aggregate of narrowing-conversion (CWE-681), unchecked-sexp-type
(CWE-686) Checked here: c, cpp.

## Reported

```
int *p = (int *) REAL(x);
```

## Not reported

```
int *p = INTEGER(PROTECT(Rf_coerceVector(x, INTSXP)));
```

## Suppress it

Put `rcanary: ignore RC5111` in a comment on the line, or on the line above.

