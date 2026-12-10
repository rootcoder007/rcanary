# RC5074: Incorrect Pointer Scaling

- **Rule:** `RC5074`
- **Slug:** `pointer-scaled-twice`
- **CWE:** CWE-468
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

C: pointer arithmetic p + e or p += e where p is declared T* with T not
char/unsigned char/void/uint8_t and e contains sizeof(...), i.e.
double scaling Checked here: c, cpp.

## Reported

```
int *q = p + i * sizeof(int);
```

## Not reported

```
int *q = p + i;  /* or (char *) p + i * sizeof(int) */
```

## Suppress it

Put `rcanary: ignore RC5074` in a comment on the line, or on the line above.

