# RC5007: Buffer Under-read

- **Rule:** `RC5007`
- **Slug:** `buffer-underread`
- **CWE:** CWE-127
- **Severity:** warning
- **Precision:** low
- **Languages:** c, cpp

## What it reports

Read via subscript s[i - k] / s[strlen(s) - 1] / *(p - 1), or a read
loop decrementing a pointer (while (*p != c) p--), with no comparison
against 0/start of buffer in the function Checked here: c, cpp.

## Reported

```
while (*p != '/') p--;
```

## Not reported

```
while (p > path && *p != '/') p--;
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC5007` in a comment on the line, or on the line above.

