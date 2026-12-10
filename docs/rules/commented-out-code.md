# RC4224: Invokable Control Element with Excessive Volume of Commented-out Code

- **Rule:** `RC4224`
- **Slug:** `commented-out-code`
- **CWE:** CWE-1085
- **Severity:** note
- **Precision:** medium
- **Languages:** r, c, cpp, java, javascript, typescript, python

## What it reports

inside a function body, comment lines that parse as code (R:
parse(text=) succeeds; C/Java: ends in `;`/brace with identifiers)
exceed 5 lines or 20% of body Checked here: r, c, cpp, java,
javascript, typescript, python.

## Reported

```
f <- function(x) {
  # x <- clean(x)
  # x <- x[x > 0]
  # y <- log(x)
  # z <- y * 2
  # w <- z + 1
  x
}
```

## Not reported

```
f <- function(x) {
  # Negative values are kept on purpose.
  x
}
```

## Suppress it

Put `rcanary: ignore RC4224` in a comment on the line, or on the line above.

