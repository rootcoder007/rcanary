# RC5024: Improper Handling of Missing Values

- **Rule:** `RC5024`
- **Slug:** `na-string-unchecked`
- **CWE:** CWE-230
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

CHAR(STRING_ELT(x, i)) / Rf_translateChar / Rcpp as<std::string> result
used (fopen/strcmp/strlen/mkChar copy) without a STRING_ELT(x, i) ==
NA_STRING comparison in the function; NA arrives as the literal text
"NA"; also REAL(x)[i] used as index without ISNAN/R_FINITE Checked
here: c, cpp.

## Reported

```
FILE *f = fopen(CHAR(STRING_ELT(path, 0)), "r");
```

## Not reported

```
if (STRING_ELT(path, 0) == NA_STRING) error("path is NA"); FILE *f = fopen(translateChar(STRING_ELT(path, 0)), "r");
```

## Suppress it

Put `rkanary: ignore RC5024` in a comment on the line, or on the line above.

