# Rule catalogue

The rules Quarry applies, their CWE mapping and their default severity.
Rule identifiers are stable: suppressions name them, so they do not
change between releases.

## Usage

``` r
quarry_rules()
```

## Value

A data frame with one row per rule.

## Examples

``` r
rules <- quarry_rules()
rules[rules$level == "error", c("id", "slug", "cwe")]
#>       id                    slug     cwe
#> 1 RQ1001       command-injection  CWE-78
#> 2 RQ1002          eval-injection  CWE-95
#> 3 RQ1003           sql-injection  CWE-89
#> 5 RQ1005  unsafe-deserialization CWE-502
#> 6 RQ1006        hardcoded-secret CWE-798
#> 8 RQ1008 dynamic-cpp-compilation  CWE-94
```
