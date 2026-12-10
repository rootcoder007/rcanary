# RC4138: Expression is Always True

- **Rule:** `RC4138`
- **Slug:** `always-true-condition`
- **CWE:** CWE-571
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, c, cpp, java, javascript, typescript, python

## What it reports

R: if (TRUE), length(.) >= 0, nchar(.) >= 0, while (TRUE) without
break/return. C-family: x != K1 || x != K2 with distinct literals,
unsigned >= 0, (x | nonzero literal). Checked here: r, c, cpp, java,
javascript, typescript, python.

## Reported

```
if (type != "a" || type != "b") stop("bad")
```

## Not reported

```
if (type != "a" && type != "b") stop("bad")
```

## Suppress it

Put `rcanary: ignore RC4138` in a comment on the line, or on the line above.

