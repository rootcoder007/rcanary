# RC5002: Stack-based Buffer Overflow

- **Rule:** `RC5002`
- **Slug:** `unbounded-alloca`
- **CWE:** CWE-121
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

RC3002/RC3003 writes into stack arrays; new:
alloca()/__builtin_alloca() with non-literal size, and variable-length
array declarations 'T name[expr]' where expr is not a constant Checked
here: c, cpp.

## Reported

```
char *tmp = alloca(n);
```

## Not reported

```
char *tmp = R_alloc(n, 1);
```

## Suppress it

Put `rcanary: ignore RC5002` in a comment on the line, or on the line above.

