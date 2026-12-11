# RC4215: Excessive Use of Hard-Coded Literals in Initialization

- **Rule:** `RC4215`
- **Slug:** `hardcoded-init-literals`
- **CWE:** CWE-1052
- **Severity:** note
- **Precision:** low
- **Languages:** r

## What it reports

initialisers whose right side is a non-trivial literal (string, float,
or integer outside -1..2) inside function bodies, counted per
function; flag > N (default 10) Checked here: r.

## Reported

```
f <- function() { a <- 0.0375; b <- "/srv/app"; c <- 8192; d <- 0.25; e <- "x"; g <- 4096; h <- 0.5; i <- "y"; j <- 1024; k <- 0.75 }
```

## Not reported

```
f <- function(cfg = config::get()) cfg$rate
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC4215` in a comment on the line, or on the line above.

