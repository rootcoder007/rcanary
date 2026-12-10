# RC5167: Improperly Controlled Sequential Memory Allocation

- **Rule:** `RC5167`
- **Slug:** `unbounded-alloc-in-loop`
- **CWE:** CWE-1325
- **Severity:** warning
- **Precision:** low
- **Languages:** c, cpp

## What it reports

Allocation (malloc/calloc/R_alloc/allocVector/new) inside a loop whose
trip count derives from untrusted input with no running total cap; R
vector growth x <- c(x, ...) in a loop bounded by tainted value.
Checked here: c, cpp.

## Reported

```
for(i=0;i<n_in;i++) p[i] = malloc(sz);
```

## Not reported

```
if (n_in > MAX_ITEMS) return -1; for(i=0;i<n_in;i++) p[i] = malloc(sz);
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC5167` in a comment on the line, or on the line above.

