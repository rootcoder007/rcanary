# RC4226: Inconsistent Naming Conventions for Identifiers

- **Rule:** `RC4226`
- **Slug:** `inconsistent-naming`
- **CWE:** CWE-1099
- **Severity:** note
- **Precision:** low
- **Languages:** r, python

## What it reports

identifiers in one package/module mix naming styles (snake_case,
camelCase, dot.case, UPPER) for the same kind (functions vs
variables), majority style taken as the convention; lintr
object_name_linter equivalent Checked here: r, python.

## Reported

```
read_data <- function(p) p
writeData <- function(x) x
```

## Not reported

```
read_data <- function(p) p
write_data <- function(x) x
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC4226` in a comment on the line, or on the line above.

