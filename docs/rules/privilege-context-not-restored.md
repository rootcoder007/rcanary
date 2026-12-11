# RC5031: Privilege Context Switching Error

- **Rule:** `RC5031`
- **Slug:** `privilege-context-not-restored`
- **CWE:** CWE-270
- **Severity:** warning
- **Precision:** low
- **Languages:** c, cpp

## What it reports

C: seteuid(0)/setegid(0) (temporary raise) followed in the same
function by a return/goto/error path that is reached before the
matching seteuid(uid) restore (CFG over brace-balanced body). Checked
here: c, cpp.

## Reported

```
seteuid(0); if (open_cfg() < 0) return -1; seteuid(uid);
```

## Not reported

```
seteuid(0); fd = open_cfg(); seteuid(uid); if (fd < 0) return -1;
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC5031` in a comment on the line, or on the line above.

