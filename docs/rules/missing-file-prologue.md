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

## Suppress it

Put `rcanary: ignore RC7705` in a comment on the line, or on the line above.

