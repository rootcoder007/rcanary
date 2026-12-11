# RC5075: Use of Pointer Subtraction to Determine Size

- **Rule:** `RC5075`
- **Slug:** `cross-object-pointer-diff`
- **CWE:** CWE-469
- **Severity:** warning
- **Precision:** low
- **Languages:** c, cpp

## What it reports

Pointer subtraction across objects: q - p (used as a size/length) where
q and p are assigned from different allocation calls, different
arrays, or different struct members in the same function; ptrdiff of
pointers from different parameters used as a length Checked here: c,
cpp.

## Reported

```
char *a = malloc(n), *b = malloc(m); size_t len = b - a;
```

## Not reported

```
size_t len = (size_t) (end - start);  /* both into the same buffer */
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC5075` in a comment on the line, or on the line above.

