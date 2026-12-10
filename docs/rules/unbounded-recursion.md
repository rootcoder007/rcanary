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

## Suppress it

Put `rcanary: ignore RC4162` in a comment on the line, or on the line above.

