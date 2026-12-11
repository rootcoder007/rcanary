# RC5070: Deletion of Data Structure Sentinel

- **Rule:** `RC5070`
- **Slug:** `strncpy-no-terminator`
- **CWE:** CWE-463
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

C: strncpy(dst, src, n) not followed, before the next use of dst, by
dst[n-1] = '\0' (or 0), where n is sizeof(dst) or the buffer size;
also memcpy of a string length strlen(s) (without +1) into a buffer
later passed to str*/printf("%s") Checked here: c, cpp.

## Reported

```
strncpy(name, CHAR(STRING_ELT(x, 0)), sizeof name); Rprintf("%s", name);
```

## Not reported

```
snprintf(name, sizeof name, "%s", CHAR(STRING_ELT(x, 0)));
```

## Suppress it

Put `rkanary: ignore RC5070` in a comment on the line, or on the line above.

