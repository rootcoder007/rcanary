# RC4137: Expression is Always False

- **Rule:** `RC4137`
- **Slug:** `always-false-condition`
- **CWE:** CWE-570
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, c, cpp, java, javascript, typescript

## What it reports

R: if (FALSE), length(.) < 0, nchar(.) < 0, x == NA (never TRUE),
is.null(x) && !is.null(x). C-family: x == K1 && x == K2 with distinct
literals, unsigned < 0 (where declared type visible), (x & 0). Checked
here: r, c, cpp, java, javascript, typescript.

## Reported

```
if (length(x) < 0) stop("empty")
```

## Not reported

```
if (length(x) == 0) stop("empty")
```

## Suppress it

Put `rkanary: ignore RC4137` in a comment on the line, or on the line above.

