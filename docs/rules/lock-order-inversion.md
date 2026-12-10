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

## Suppress it

Put `rcanary: ignore RC5141` in a comment on the line, or on the line above.

