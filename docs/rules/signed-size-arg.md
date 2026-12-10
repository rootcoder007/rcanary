# RC5020: Signed to Unsigned Conversion Error

- **Rule:** `RC5020`
- **Slug:** `signed-size-arg`
- **CWE:** CWE-195
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

A signed value from R or text (asInteger()/INTEGER(x)[k]/asReal
cast/atoi/strtol/Rcpp as<int>) passed as a size/count argument
(memcpy/memset/malloc/fread/strncpy/R_alloc/allocVector) without a >=
0 / < 0 / == NA_INTEGER check on that identifier in the function
Checked here: c, cpp.

## Reported

```
int n = asInteger(sn); memset(buf, 0, n);
```

## Not reported

```
int n = asInteger(sn); if (n == NA_INTEGER || n < 0 || (size_t) n > sizeof buf) error("n"); memset(buf, 0, n);
```

## Suppress it

Put `rcanary: ignore RC5020` in a comment on the line, or on the line above.

