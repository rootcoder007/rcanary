# RC5165: Improper Validation of Specified Index, Position, or Offset in Input

- **Rule:** `RC5165`
- **Slug:** `unchecked-index-input`
- **CWE:** CWE-1285
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp, r

## What it reports

Taint: untrusted index (asInteger/INTEGER()[i] of .Call args, request
data, commandArgs) used as array subscript p[idx], VECTOR_ELT(x, idx),
SET_*_ELT, or R x[[idx]] with no range comparison (idx < 0 || idx >=
n) on the path. Checked here: c, cpp, r.

## Reported

```
double v = REAL(x)[asInteger(i)];
```

## Not reported

```
int k = asInteger(i); if (k < 0 || k >= XLENGTH(x)) Rf_error("i out of range"); double v = REAL(x)[k];
```

## Suppress it

Put `rkanary: ignore RC5165` in a comment on the line, or on the line above.

