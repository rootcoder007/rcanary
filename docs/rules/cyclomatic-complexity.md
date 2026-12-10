# RC4234: Excessive McCabe Cyclomatic Complexity

- **Rule:** `RC4234`
- **Slug:** `cyclomatic-complexity`
- **CWE:** CWE-1121
- **Severity:** note
- **Precision:** low
- **Languages:** r, c, cpp, java, javascript, typescript

## What it reports

McCabe cyclomatic complexity per function from R/cfg.R CFG (decision
points + 1) > 15 Checked here: r, c, cpp, java, javascript,
typescript.

## Reported

```
f <- function(x) { if (x == 1) 1; if (x == 2) 2; if (x == 3) 3; if (x == 4) 4; if (x == 5) 5; if (x == 6) 6; if (x == 7) 7; if (x == 8) 8; if (x == 9) 9; if (x == 10) 10; if (x == 11) 11; if (x == 12) 12; if (x == 13) 13; if (x == 14) 14; if (x == 15) 15; if (x == 16) 16 }
```

## Not reported

```
f <- function(x) if (x %in% 1:16) x
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC4234` in a comment on the line, or on the line above.

