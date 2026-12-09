# Convert a scan result to SARIF 2.1.0

The output is the format GitHub code scanning and most SARIF viewers
consume. Upload it with \`github/codeql-action/upload-sarif\`.

## Usage

``` r
rcanary_sarif(result)
```

## Arguments

- result:

  A `rcanary_result` from
  [`rcanary_scan`](https://rootcoder007.github.io/rcanary/reference/rcanary_scan.md).

## Value

A SARIF document as an R list.

## Examples

``` r
dir <- tempfile()
dir.create(dir)
writeLines("system(commandArgs(TRUE))", file.path(dir, "a.R"))
sarif <- rcanary_sarif(rcanary_scan(dir, quiet = TRUE))
sarif$version
#> [1] "2.1.0"
```
