# RC7701: Missing Documentation for Design

- **Rule:** `RC7701`
- **Slug:** `missing-design-doc`
- **CWE:** CWE-1053
- **Severity:** note
- **Precision:** low
- **Languages:** repo

## What it reports

no design document found: none of ARCHITECTURE.md, DESIGN.md,
docs/design*, docs/architecture*, a vignette/doc page with an
Architecture or Design heading Checked here: repo.

## Reported

```
f <- function() 1
```

## Not reported

```
==> R/a.R <==
f <- function() 1
==> ARCHITECTURE.md <==
# Architecture
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC7701` in a comment on the line, or on the line above.

