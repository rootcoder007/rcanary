# RC7705: Source Code Element without Standard Prologue

- **Rule:** `RC7705`
- **Slug:** `missing-file-prologue`
- **CWE:** CWE-1115
- **Severity:** note
- **Precision:** low
- **Languages:** r, python, c, cpp, java, javascript, typescript, go, bash, rust

## What it reports

source file whose first comment block lacks the project prologue
(default: SPDX-License-Identifier line; configurable regex) Checked
here: r, python, c, cpp, java, javascript, typescript, go, bash, rust.

## Reported

```
f <- function() 1
```

## Not reported

```
# SPDX-License-Identifier: MIT
f <- function() 1
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC7705` in a comment on the line, or on the line above.

