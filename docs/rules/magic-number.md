# RC4227: Insufficient Use of Symbolic Constants

- **Rule:** `RC4227`
- **Slug:** `magic-number`
- **CWE:** CWE-1106
- **Severity:** note
- **Precision:** low
- **Languages:** r, c, cpp, java, javascript, typescript, python

## What it reports

numeric literals other than -1, 0, 1, 2 (and 100/1000 in obvious
contexts) in expressions inside functions, not in constant definitions
or default arguments Checked here: r, c, cpp, java, javascript,
typescript, python.

## Reported

```
if (n > 8192) chunk(x)
```

## Not reported

```
if (n > max_chunk) chunk(x)
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC4227` in a comment on the line, or on the line above.

