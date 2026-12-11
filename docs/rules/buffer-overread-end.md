# RC5131: Access of Memory Location After End of Buffer

- **Rule:** `RC5131`
- **Slug:** `buffer-overread-end`
- **CWE:** CWE-788
- **Severity:** error
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

read past end: loop i <= len over an array/XLENGTH, buf[len] read,
strncpy without terminator followed by strlen/printf, memcpy/memcmp
length > sizeof(src) Checked here: c, cpp.

## Reported

```
for (i = 0; i <= n; i++) s += x[i];
```

## Not reported

```
for (i = 0; i < n; i++) s += x[i];
```

## Suppress it

Put `rkanary: ignore RC5131` in a comment on the line, or on the line above.

