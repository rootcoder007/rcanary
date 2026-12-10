# RC7509: Class with Excessive Number of Child Classes

- **Rule:** `RC7509`
- **Slug:** `too-many-subclasses`
- **CWE:** CWE-1086
- **Severity:** note
- **Precision:** low
- **Languages:** repo

## What it reports

class with more than 10 direct subclasses in the scanned code Checked
here: repo.

## Reported

```
==> R/classes.R <==
setClass("A1", contains = "Base")
setClass("A2", contains = "Base")
setClass("A3", contains = "Base")
setClass("A4", contains = "Base")
setClass("A5", contains = "Base")
setClass("A6", contains = "Base")
setClass("A7", contains = "Base")
setClass("A8", contains = "Base")
setClass("A9", contains = "Base")
setClass("A10", contains = "Base")
setClass("A11", contains = "Base")
```

## Not reported

```
==> R/classes.R <==
setClass("A1", contains = "Base")
setClass("A2", contains = "Base")
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC7509` in a comment on the line, or on the line above.

