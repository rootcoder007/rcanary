# RC4229: Use of Same Variable for Multiple Purposes

- **Rule:** `RC4229`
- **Slug:** `variable-reuse-multiple-purposes`
- **CWE:** CWE-1109
- **Severity:** note
- **Precision:** low
- **Languages:** r

## What it reports

same local name assigned values of different inferred kinds (string vs
numeric vs data frame/list) in one function, excluding NULL init
Checked here: r.

## Reported

```
x <- read.csv(p); x <- nrow(x); x <- paste("rows:", x)
```

## Not reported

```
d <- read.csv(p); n <- nrow(d); label <- paste("rows:", n)
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC4229` in a comment on the line, or on the line above.

