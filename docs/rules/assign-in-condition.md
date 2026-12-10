# RC5079: Assigning instead of Comparing

- **Rule:** `RC5079`
- **Slug:** `assign-in-condition`
- **CWE:** CWE-481
- **Severity:** warning
- **Precision:** high
- **Languages:** c, cpp, java, javascript, typescript, php

## What it reports

Single = as the top-level operator of an if/while/for condition, not
wrapped in an extra pair of parentheses. (In R `if (x = 1)` is a parse
error, so R is immune.) Checked here: c, cpp, java, javascript,
typescript, php.

## Reported

```
if (len = 0) return;
```

## Not reported

```
if (len == 0) return;
```

## Suppress it

Put `rcanary: ignore RC5079` in a comment on the line, or on the line above.

