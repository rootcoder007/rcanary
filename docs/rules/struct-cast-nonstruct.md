# RC5087: Attempt to Access Child of a Non-structure Pointer

- **Rule:** `RC5087`
- **Slug:** `struct-cast-nonstruct`
- **CWE:** CWE-588
- **Severity:** warning
- **Precision:** low
- **Languages:** c, cpp

## What it reports

Cast to a struct/class pointer ((struct S *)x, reinterpret_cast<S*>(x))
where x is declared in the same function as a scalar pointer/array
(int *, char[], double *, REAL()/INTEGER() results) and the cast
result is dereferenced with -> or .member. Checked here: c, cpp.

## Reported

```
double *v = REAL(x); struct pt *p = (struct pt *)v; p->y = 0;
```

## Not reported

```
struct pt *p = (struct pt *)R_ExternalPtrAddr(xp); p->y = 0;
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC5087` in a comment on the line, or on the line above.

