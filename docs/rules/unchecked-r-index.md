# RC5008: Improper Validation of Array Index

- **Rule:** `RC5008`
- **Slug:** `unchecked-r-index`
- **CWE:** CWE-129
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

In one C/C++ function body: identifier assigned from
asInteger()/Rf_asInteger()/INTEGER(arg)[k]/as<int>() (an index passed
from R) is later used inside a [] subscript or as pointer offset, with
no comparison (<, <=, >, >=) involving that identifier in the same
body; also flag Rcpp x[idx] where idx comes from an IntegerVector
argument without a bounds test Checked here: c, cpp.

## Reported

```
int k = asInteger(sk); return ScalarReal(REAL(x)[k]);
```

## Not reported

```
int k = asInteger(sk); if (k < 0 || k >= XLENGTH(x)) error("bad index"); return ScalarReal(REAL(x)[k]);
```

## Suppress it

Put `rkanary: ignore RC5008` in a comment on the line, or on the line above.

