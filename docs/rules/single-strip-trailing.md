# RC4025: Improper Neutralization of Multiple Trailing Special Elements

- **Rule:** `RC4025`
- **Slug:** `single-strip-trailing`
- **CWE:** CWE-163
- **Severity:** warning
- **Precision:** low
- **Languages:** r, javascript, typescript

## What it reports

Single-occurrence strip of a trailing special element on tainted data:
R sub("/$", ...) / sub("\\.$", ...) / substr(x, 1, nchar(x) - 1);
Python s[:-1]/rstrip of a multi-char literal; JS replace(/\/$/, ...)
without + quantifier; then a path/compare sink Checked here: r,
javascript, typescript.

## Reported

```
d <- sub("/$", "", input$dir)
```

## Not reported

```
d <- sub("/+$", "", input$dir)
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC4025` in a comment on the line, or on the line above.

