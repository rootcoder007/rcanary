# RC5141: Deadlock

- **Rule:** `RC5141`
- **Slug:** `lock-order-inversion`
- **CWE:** CWE-833
- **Severity:** warning
- **Precision:** low
- **Languages:** c, cpp

## What it reports

lock-order inversion (functions acquiring A then B and B then A),
non-recursive mutex locked twice in the same call chain, early return
while holding a lock Checked here: c, cpp.

## Reported

```
void f(void) { lock(a); lock(b); }
void g(void) { lock(b); lock(a); }
```

## Not reported

```
void f(void) { lock(a); lock(b); }
void g(void) { lock(a); lock(b); }
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC5141` in a comment on the line, or on the line above.

