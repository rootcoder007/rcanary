# RC5025: Improper Handling of Extra Values

- **Rule:** `RC5025`
- **Slug:** `scalar-arg-unchecked`
- **CWE:** CWE-231
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

A .Call/.External entry point reads
INTEGER(a)[0]/REAL(a)[0]/LOGICAL(a)[0]/STRING_ELT(a, 0)/asInteger(a)
for an argument with no LENGTH/XLENGTH/length check on that argument
in the function: extra values are silently dropped and a length-0
argument is an out-of-bounds read Checked here: c, cpp.

## Reported

```
SEXP f(SEXP n) { int k = INTEGER(n)[0]; ... }
```

## Not reported

```
SEXP f(SEXP n) { if (XLENGTH(n) != 1) error("n must be length 1"); int k = INTEGER(n)[0]; ... }
```

## Suppress it

Put `rkanary: ignore RC5025` in a comment on the line, or on the line above.

