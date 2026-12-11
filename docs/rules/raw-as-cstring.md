# RC5012: Improper Neutralization of Null Byte or NUL Character

- **Rule:** `RC5012`
- **Slug:** `raw-as-cstring`
- **CWE:** CWE-158
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

C/C++: a str*/printf-family call (strlen, strcpy, strcmp, strchr,
strdup, mkChar, Rf_mkChar, %s) whose argument contains (char *)
RAW(...) or (const char *) RAW(...) without a length-taking variant
(mkCharLen, memchr, strnlen); raw vectors may contain NUL or lack a
terminator Checked here: c, cpp.

## Reported

```
SEXP s = mkChar((const char *) RAW(x));
```

## Not reported

```
SEXP s = mkCharLenCE((const char *) RAW(x), XLENGTH(x), CE_BYTES);
```

## Suppress it

Put `rkanary: ignore RC5012` in a comment on the line, or on the line above.

