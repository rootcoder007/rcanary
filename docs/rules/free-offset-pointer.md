# RC5115: Free of Pointer not at Start of Buffer

- **Rule:** `RC5115`
- **Slug:** `free-offset-pointer`
- **CWE:** CWE-761
- **Severity:** error
- **Precision:** high
- **Languages:** c, cpp

## What it reports

free()/R_Free/realloc called on a pointer that was advanced after
allocation (p++, p += n, p = p + k on the allocated variable) or on an
offset expression (free(p + off), free(&buf[i])) Checked here: c, cpp.

## Reported

```
char *p = malloc(n); while (*p == ' ') p++; free(p);
```

## Not reported

```
char *base = malloc(n), *p = base; while (*p == ' ') p++; free(base);
```

## Suppress it

Put `rkanary: ignore RC5115` in a comment on the line, or on the line above.

