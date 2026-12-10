# RC5155: Floating Point Comparison with Incorrect Operator

- **Rule:** `RC5155`
- **Slug:** `float-equality`
- **CWE:** CWE-1077, CWE-1339
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, python, javascript, typescript, java, c, cpp

## What it reports

`==`/`!=` with an operand of float/double type (C/C++/Java by declared
type; R/Python when an operand is a non-integer literal or result of
`/`, sqrt, mean, etc.) Checked here: r, python, javascript,
typescript, java, c, cpp.

## Reported

```
if (mean(x) == 0.3) message("ok")
```

## Not reported

```
if (isTRUE(all.equal(mean(x), 0.3))) message("ok")
```

## Suppress it

Put `rcanary: ignore RC5155` in a comment on the line, or on the line above.

