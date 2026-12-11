# RC5018: Integer Coercion Error

- **Rule:** `RC5018`
- **Slug:** `xlength-to-int`
- **CWE:** CWE-192, CWE-197
- **Severity:** warning
- **Precision:** high
- **Languages:** c, cpp

## What it reports

Shares the CWE-197 rule: a declaration or assignment of type
int/unsigned/long (not R_xlen_t, ptrdiff_t, size_t, int64_t)
initialised from
XLENGTH()/Rf_xlength()/xlength()/Rf_xlengthgets()/Rcpp
.size()/.length()/strlen() truncates a 64-bit length Checked here: c,
cpp.

## Reported

```
int n = XLENGTH(x);
```

## Not reported

```
R_xlen_t n = XLENGTH(x);
```

## Suppress it

Put `rkanary: ignore RC5018` in a comment on the line, or on the line above.

