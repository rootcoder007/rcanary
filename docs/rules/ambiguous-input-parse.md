# RC4010: Misinterpretation of Input

- **Rule:** `RC4010`
- **Slug:** `ambiguous-input-parse`
- **CWE:** CWE-115
- **Severity:** note
- **Precision:** low
- **Languages:** r, python

## What it reports

request data passed to type-guessing parsers whose result drives logic
without a type check: R utils::type.convert(), jsonlite::fromJSON()
default simplification, as.logical()/as.numeric() without is.na()
check; Python yaml.load without SafeLoader, int()/float() on request
data in a comparison; JS == comparisons on request fields Checked
here: r, python.

## Reported

```
if (as.logical(req$args$admin)) grant()
```

## Not reported

```
if (identical(req$args$admin, "true")) grant()
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC4010` in a comment on the line, or on the line above.

