# RC5108: Function Call With Incorrectly Specified Argument Value

- **Rule:** `RC5108`
- **Slug:** `sizeof-pointer-length`
- **CWE:** CWE-687
- **Severity:** warning
- **Precision:** high
- **Languages:** c, cpp

## What it reports

size argument of memcpy/memset/strncpy/snprintf/fgets/read is sizeof(p)
where p is a pointer (not an array); malloc(strlen(s)) without +1;
snprintf size argument larger than the destination array Checked here:
c, cpp.

## Reported

```
char *d = malloc(64); snprintf(d, sizeof(d), "%s", s);
```

## Not reported

```
char *d = malloc(64); snprintf(d, 64, "%s", s);
```

## Suppress it

Put `rcanary: ignore RC5108` in a comment on the line, or on the line above.

