# RC5003: Heap-based Buffer Overflow

- **Rule:** `RC5003`
- **Slug:** `alloc-size-overflow`
- **CWE:** CWE-122, CWE-190, CWE-680
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

RC3002/RC3003 writes into heap buffers; new:
malloc()/realloc()/R_alloc()/Calloc-free allocation whose size
argument multiplies two non-literal operands without a preceding
overflow check (size wraps, then copy overflows) Checked here: c, cpp.

## Reported

```
double *v = malloc(n * m * sizeof(double));
```

## Not reported

```
double *v = calloc((size_t) n * m, sizeof(double)); /* or R_Calloc */
```

## Suppress it

Put `rkanary: ignore RC5003` in a comment on the line, or on the line above.

