# RC5105: Incorrect Conversion between Numeric Types

- **Rule:** `RC5105`
- **Slug:** `narrowing-conversion`
- **CWE:** CWE-681
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

narrowing conversion without range check: R C API int n =
XLENGTH(x)/Rf_xlength(x)/R_xlen_t; (int) Rf_asReal(x); size_t to int;
double to int cast of input; int to unsigned char; R: as.integer() on
doubles from input used as index or size (NA above 2^31-1) Checked
here: c, cpp.

## Reported

```
int n = XLENGTH(x);
```

## Not reported

```
R_xlen_t n = XLENGTH(x);
```

## Suppress it

Put `rcanary: ignore RC5105` in a comment on the line, or on the line above.

