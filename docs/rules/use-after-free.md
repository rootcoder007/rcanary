# RC5065: Use After Free

- **Rule:** `RC5065`
- **Slug:** `use-after-free`
- **CWE:** CWE-416, CWE-825
- **Severity:** error
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

C: after free(p)/R_Free(p)/delete p, a later use of p (p->, p[, *p, p
passed as argument, return p) in the same function with no intervening
reassignment of p Checked here: c, cpp.

## Reported

```
free(node); Rprintf("%d\n", node->id);
```

## Not reported

```
int id = node->id; free(node); Rprintf("%d\n", id);
```

## Suppress it

Put `rkanary: ignore RC5065` in a comment on the line, or on the line above.

