# RC5014: Improper Null Termination

- **Rule:** `RC5014`
- **Slug:** `strncpy-no-nul`
- **CWE:** CWE-170
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

C/C++: strncpy(dst, src, n) not followed within the next 3 statements
by an assignment dst[...] = '\0' or 0 (or by snprintf/strlcpy
instead); also read()/fread()/memcpy into a char buffer later passed
to str*/mkChar with no terminator write in between Checked here: c,
cpp.

## Reported

```
strncpy(buf, s, sizeof buf); Rprintf("%s", buf);
```

## Not reported

```
snprintf(buf, sizeof buf, "%s", s); Rprintf("%s", buf);
```

## Suppress it

Put `rkanary: ignore RC5014` in a comment on the line, or on the line above.

