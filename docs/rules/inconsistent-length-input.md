# RC5166: Improper Validation of Consistency within Input

- **Rule:** `RC5166`
- **Slug:** `inconsistent-length-input`
- **CWE:** CWE-1288
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

Loop bounded by XLENGTH/LENGTH of one SEXP (or a length field read from
input) that indexes a second SEXP/buffer whose length is never
referenced or compared in the function; memcpy using a header length
field without comparing to buffer size. Checked here: c, cpp.

## Reported

```
for(i=0;i<XLENGTH(x);i++) s += REAL(x)[i]*REAL(w)[i];
```

## Not reported

```
if (XLENGTH(w) != XLENGTH(x)) Rf_error("length"); for(i=0;i<XLENGTH(x);i++) s += REAL(x)[i]*REAL(w)[i];
```

## Suppress it

Put `rcanary: ignore RC5166` in a comment on the line, or on the line above.

