# RC5154: Unconditional Control Flow Transfer outside of Switch Block

- **Rule:** `RC5154`
- **Slug:** `goto-outside-switch`
- **CWE:** CWE-1075
- **Severity:** note
- **Precision:** low
- **Languages:** c, cpp

## What it reports

goto (and setjmp/longjmp) outside a switch; forward goto to a cleanup
label at function end is exempt Checked here: c, cpp.

## Reported

```
loop: if (i < n) { i++; goto loop; }
```

## Not reported

```
for (i = 0; i < n; i++) { ... }
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC5154` in a comment on the line, or on the line above.

