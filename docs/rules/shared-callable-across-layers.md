# RC7512: Use of Same Invokable Control Element in Multiple Architectural Layers

- **Rule:** `RC7512`
- **Slug:** `shared-callable-across-layers`
- **CWE:** CWE-1092
- **Severity:** note
- **Precision:** low
- **Languages:** repo

## What it reports

with declared layers, a single function/method called from files in
more than one non-utility layer Checked here: repo.

## Reported

```
==> utils/fmt.R <==
fmt_row <- function(x) x
==> ui/app.R <==
fmt_row(1)
==> db/query.R <==
fmt_row(2)
```

## Not reported

```
==> utils/fmt.R <==
fmt_row <- function(x) x
==> ui/app.R <==
fmt_row(1)
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC7512` in a comment on the line, or on the line above.

