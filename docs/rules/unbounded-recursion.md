# RC4162: Uncontrolled Recursion

- **Rule:** `RC4162`
- **Slug:** `unbounded-recursion`
- **CWE:** CWE-674
- **Severity:** warning
- **Precision:** low
- **Languages:** r, python

## What it reports

self- or mutually-recursive function (call graph cycle) that walks
input-derived structure (lists from jsonlite::fromJSON/yaml, xml2
children, parser tokens; C parser recursion) with no depth parameter
compared against a bound and no explicit stack Checked here: r,
python.

## Reported

```
walk <- function(x) if (is.list(x)) lapply(x, walk) else x
```

## Not reported

```
walk <- function(x, depth = 0) { if (depth > 100) stop("too deep"); if (is.list(x)) lapply(x, walk, depth = depth + 1) else x }
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC4162` in a comment on the line, or on the line above.

