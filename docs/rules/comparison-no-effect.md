# RC4105: Comparing instead of Assigning

- **Rule:** `RC4105`
- **Slug:** `comparison-no-effect`
- **CWE:** CWE-482
- **Severity:** warning
- **Precision:** high
- **Languages:** r, c, cpp, javascript, typescript, java, python

## What it reports

Expression statement whose top-level operator is ==/!= (result
discarded): C-family `x == 1;`; R a non-final statement in a braced
block whose top call is ==; Python bare `x == 1` statement. Checked
here: r, c, cpp, javascript, typescript, java, python.

## Reported

```
{ n == 0; run(n) }
```

## Not reported

```
{ n <- 0; run(n) }
```

## Suppress it

Put `rcanary: ignore RC4105` in a comment on the line, or on the line above.

