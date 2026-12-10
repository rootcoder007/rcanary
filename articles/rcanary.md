# Finding taint in R code

RCanary answers one question about R code: does a value that a user
controls reach a function that executes, queries, or writes something?
It answers it by walking R’s own syntax tree, not by matching text, so
[`paste()`](https://rdrr.io/r/base/paste.html) chains, pipes, helper
functions and `$` access are followed.

## A small example

``` r

code <- c(
  "run <- function() {",
  "  file <- commandArgs(trailingOnly = TRUE)[1]",
  "  system(paste('wc -l', file))",
  "}"
)
cat(code, sep = "\n")
#> run <- function() {
#>   file <- commandArgs(trailingOnly = TRUE)[1]
#>   system(paste('wc -l', file))
#> }
```

[`commandArgs()`](https://rdrr.io/r/base/commandArgs.html) is a source.
[`paste()`](https://rdrr.io/r/base/paste.html) propagates taint.
[`system()`](https://rdrr.io/r/base/system.html) is a sink. RCanary
reports the path in one pass:

``` r

dir1 <- tempfile("rcanary")
dir.create(dir1)
writeLines(code, file.path(dir1, "run.R"))
result <- rcanary_scan(dir1, quiet = TRUE)
result
#> rcanary 0.0.1: 1 finding in 1 file
#>  level   rule  file line                          message
#>  error RC1001 run.R    3 Untrusted input reaches system()
#> 6 weakness(es) need confirmation (not checked by code): CWE-213, CWE-671, CWE-1248, CWE-1297, CWE-1319, CWE-1351
```

The location is the sink call, which is the line a reviewer has to
change:

``` r

result$findings[, c("rule", "line", "message")]
#>     rule line                          message
#> 1 RC1001    3 Untrusted input reaches system()
```

## Sanitizers clear the path

[`shQuote()`](https://rdrr.io/r/base/shQuote.html) makes the argument
safe for a shell. The analyser clears the command kind of taint and the
finding disappears, without a suppression comment:

``` r

safe <- c(
  "run <- function() {",
  "  file <- commandArgs(trailingOnly = TRUE)[1]",
  "  system(paste('wc -l', shQuote(file)))",
  "}"
)
dir2 <- tempfile("rcanary")
dir.create(dir2)
writeLines(safe, file.path(dir2, "safe.R"))
rcanary_scan(dir2, quiet = TRUE)$findings[, c("rule", "line")]
#> [1] rule line
#> <0 rows> (or 0-length row.names)
```

A sanitizer on one branch does not clear an unsanitized sibling:
`system(paste(cmd, shQuote(file)))` is still a finding.

## Reports

The same result becomes SARIF for GitHub code scanning:

``` r

sarif <- rcanary_sarif(result)
sarif$version
#> [1] "2.1.0"
sarif$runs[[1]]$results[[1]]$ruleId
#> [1] "RC1001"
```

GitLab reads its own shape:

``` r

rcanary_gitlab(result)$vulnerabilities[[1]]$severity
#> [1] "High"
```

## Suppressions

When a finding is a false positive, suppress it by rule. A standalone
comment clears the next line; a trailing comment clears its own line.

``` r

suppressed <- c(
  "# rcanary: ignore RC1001",
  "system(commandArgs(TRUE))",
  "system('echo clean')"
)
dir3 <- tempfile("rcanary")
dir.create(dir3)
writeLines(suppressed, file.path(dir3, "suppressed.R"))
rcanary_scan(dir3, quiet = TRUE)$findings[, c("rule", "line")]
#> [1] rule line
#> <0 rows> (or 0-length row.names)
```

Suppressions are visible in review and can be audited with
`rcanary_scan(ignore = FALSE)`.

## What the analysis does not do

The analysis is flow-insensitive inside a scope: if any assignment to a
name is tainted, every read of that name is tainted. That is deliberate
for a first release because it is sound for the cases the rules cover,
but it over-approximates when a variable is overwritten with clean data.
Calls are followed through functions defined in the scanned package, not
through other packages or compiled code. There is no control-flow graph
and no SSA; the `rc_analyse_scope()` comment names the upgrade path.
