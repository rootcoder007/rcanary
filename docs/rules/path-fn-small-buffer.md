# RC5128: Use of Path Manipulation Function without Maximum-sized Buffer

- **Rule:** `RC5128`
- **Slug:** `path-fn-small-buffer`
- **CWE:** CWE-785
- **Severity:** error
- **Precision:** high
- **Languages:** c, cpp

## What it reports

realpath(src, buf) / getwd(buf) / GetFullPathName / PathCombine /
PathAppend where buf is a fixed array smaller than PATH_MAX/MAX_PATH
Checked here: c, cpp.

## Reported

```
char b[256]; realpath(p, b);
```

## Not reported

```
char *b = realpath(p, NULL);
```

## Suppress it

Put `rkanary: ignore RC5128` in a comment on the line, or on the line above.

