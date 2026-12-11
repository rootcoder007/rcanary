# RC5054: Divide By Zero

- **Rule:** `RC5054`
- **Slug:** `unchecked-divisor`
- **CWE:** CWE-369
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

C/C++: integer `%` or `/` whose divisor is (or is assigned from)
XLENGTH/LENGTH/Rf_xlength/Rf_length/Rf_nrows/Rf_ncols/.size()/.nrow()
or an int function parameter, with no preceding comparison of that
identifier against 0 in the function Checked here: c, cpp.

## Reported

```
R_xlen_t n = XLENGTH(x); idx = k % n;
```

## Not reported

```
if (n == 0) Rf_error("empty input"); idx = k % n;
```

## Suppress it

Put `rkanary: ignore RC5054` in a comment on the line, or on the line above.

