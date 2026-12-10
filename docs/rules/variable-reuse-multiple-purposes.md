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

## Suppress it

Put `rcanary: ignore RC4229` in a comment on the line, or on the line above.

