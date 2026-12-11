# RC5086: Assignment of a Fixed Address to a Pointer

- **Rule:** `RC5086`
- **Slug:** `fixed-address-pointer`
- **CWE:** CWE-587
- **Severity:** warning
- **Precision:** high
- **Languages:** c, cpp

## What it reports

Pointer assignment or initialisation from a cast of a non-zero integer
literal ((T *)0x..., (T *)1234, reinterpret_cast<T*>(literal)),
excluding sentinel macros like (void *)-1 for MAP_FAILED comparisons.
Checked here: c, cpp.

## Reported

```
int *p = (int *)0x7fff0000;
```

## Not reported

```
int *p = R_alloc(n, sizeof(int));
```

## Suppress it

Put `rkanary: ignore RC5086` in a comment on the line, or on the line above.

