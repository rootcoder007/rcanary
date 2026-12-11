# RC4185: Only Filtering Special Elements at an Absolute Position

- **Rule:** `RC4185`
- **Slug:** `fixed-position-filter`
- **CWE:** CWE-797
- **Severity:** note
- **Precision:** low
- **Languages:** r, c, cpp

## What it reports

validation of a tainted value at a fixed index only:
substr(x,1,1)/substring, s[0], buf[0]=='/' or removal at a fixed
offset, then the full value reaches a path/command sink Checked here:
r, c, cpp.

## Reported

```
if (substr(p, 1, 1) == "/") stop(); readLines(p)
```

## Not reported

```
p <- normalizePath(file.path(base, p)); if (!startsWith(p, base)) stop(); readLines(p)
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC4185` in a comment on the line, or on the line above.

