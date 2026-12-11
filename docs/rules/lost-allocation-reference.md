# RC5121: Missing Reference to Active Allocated Resource

- **Rule:** `RC5121`
- **Slug:** `lost-allocation-reference`
- **CWE:** CWE-771
- **Severity:** warning
- **Precision:** high
- **Languages:** c, cpp

## What it reports

result of malloc/calloc/realloc/strdup/fopen/open discarded (expression
statement) or the owning pointer reassigned before free; p =
realloc(p, n) self-assignment Checked here: c, cpp.

## Reported

```
p = realloc(p, n);
```

## Not reported

```
void *t = realloc(p, n); if (!t) return -1; p = t;
```

## Suppress it

Put `rkanary: ignore RC5121` in a comment on the line, or on the line above.

