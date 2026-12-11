# RC5133: Buffer Access Using Size of Source Buffer

- **Rule:** `RC5133`
- **Slug:** `copy-uses-source-size`
- **CWE:** CWE-806
- **Severity:** error
- **Precision:** high
- **Languages:** c, cpp

## What it reports

copy length taken from the source: memcpy/memmove/strncpy(dst, src,
sizeof(src)|strlen(src)) where dst size differs or is unknown Checked
here: c, cpp.

## Reported

```
memcpy(dst, src, sizeof(src));
```

## Not reported

```
memcpy(dst, src, sizeof(dst));
```

## Suppress it

Put `rkanary: ignore RC5133` in a comment on the line, or on the line above.

