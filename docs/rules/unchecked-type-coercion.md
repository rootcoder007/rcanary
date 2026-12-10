# RC4058: Improper Handling of Unexpected Data Type

- **Rule:** `RC4058`
- **Slug:** `unchecked-type-coercion`
- **CWE:** CWE-241
- **Severity:** warning
- **Precision:** low
- **Languages:** r, python

## What it reports

Taint: commandArgs/Sys.getenv/readline/request field ->
as.integer/as.numeric (R), int()/float() (Python), parseInt/Number
(JS) -> used in seq_len/rep/[ / range / Array(n) with no
is.na/try/isNaN guard on the path. Checked here: r, python.

## Reported

```
n <- as.integer(Sys.getenv("N")); x <- seq_len(n)
```

## Not reported

```
n <- as.integer(Sys.getenv("N")); if (is.na(n) || n < 0) stop("N must be a count"); x <- seq_len(n)
```

## Suppress it

Put `rcanary: ignore RC4058` in a comment on the line, or on the line above.

