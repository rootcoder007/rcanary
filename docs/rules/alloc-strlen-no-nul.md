# RC5010: Incorrect Calculation of Buffer Size

- **Rule:** `RC5010`
- **Slug:** `alloc-strlen-no-nul`
- **CWE:** CWE-131
- **Severity:** warning
- **Precision:** high
- **Languages:** c, cpp

## What it reports

Call to malloc/calloc/realloc/R_alloc/Calloc/R_Calloc/new char[] whose
size argument is exactly strlen(X) (no + 1), or sizeof applied to a
pointer variable that is also the destination of the allocation
(malloc(sizeof(p))) Checked here: c, cpp.

## Reported

```
char *d = malloc(strlen(s)); strcpy(d, s);
```

## Not reported

```
char *d = malloc(strlen(s) + 1); memcpy(d, s, strlen(s) + 1);
```

## Suppress it

Put `rcanary: ignore RC5010` in a comment on the line, or on the line above.

