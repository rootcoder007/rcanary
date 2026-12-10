# RC5106: Function Call With Incorrect Order of Arguments

- **Rule:** `RC5106`
- **Slug:** `swapped-arguments`
- **CWE:** CWE-683
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

C: memset(p, n, 0) / memset(p, sizeof x, c) with value and length
swapped, calloc(size, n) swapped when first is sizeof, fwrite
size/count swapped; R and C: positional argument whose variable name
equals a different formal parameter name of the callee (f(b, a) where
formals are (a, b)) Checked here: c, cpp.

## Reported

```
memset(buf, sizeof buf, 0);
```

## Not reported

```
memset(buf, 0, sizeof buf);
```

## Suppress it

Put `rcanary: ignore RC5106` in a comment on the line, or on the line above.

