# RC4232: Inaccurate Source Code Comments

- **Rule:** `RC4232`
- **Slug:** `stale-doc-comment`
- **CWE:** CWE-1116
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, python

## What it reports

doc comments contradicting code: roxygen @param names not in formals,
@return type vs returned class mismatch where inferable; Doxygen
\param name not in signature (clang -Wdocumentation); Python docstring
Args names not in def Checked here: r, python.

## Reported

```
#' @param n count
f <- function(k) k
```

## Not reported

```
#' @param k count
f <- function(k) k
```

## Suppress it

Put `rkanary: ignore RC4232` in a comment on the line, or on the line above.

