# RC4163: Incorrect Provision of Specified Functionality

- **Rule:** `RC4163`
- **Slug:** `doc-code-mismatch`
- **CWE:** CWE-684
- **Severity:** note
- **Precision:** low
- **Languages:** r

## What it reports

documented behaviour differs from code: R tools::codoc / checkDocFiles
mismatches (usage vs formals, @param for missing args, undocumented
args), @return type vs actual return class in examples, exported
function in NAMESPACE missing from docs; C prototypes in inst/include
headers vs definitions in src/ Checked here: r.

## Reported

```
#' @param na.rm Remove NA.
f <- function(x) sum(x)
```

## Not reported

```
#' @param na.rm Remove NA.
f <- function(x, na.rm = FALSE) sum(x, na.rm = na.rm)
```

## Suppress it

Put `rcanary: ignore RC4163` in a comment on the line, or on the line above.

