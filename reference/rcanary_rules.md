# Rule catalogue

The rules RCanary applies, their CWE mapping and their default severity.
Rule identifiers are stable: suppressions name them, so they do not
change between releases.

## Usage

``` r
rcanary_rules()
```

## Value

A data frame with one row per rule.

## Examples

``` r
rules <- rcanary_rules()
rules[rules$level == "error", c("id", "slug", "cwe")]
#>        id                    slug     cwe
#> 1  RC1001       command-injection  CWE-78
#> 2  RC1002          eval-injection  CWE-95
#> 3  RC1003           sql-injection  CWE-89
#> 5  RC1005  unsafe-deserialization CWE-502
#> 6  RC1006        hardcoded-secret CWE-798
#> 8  RC1008 dynamic-cpp-compilation  CWE-94
#> 13 RC3001                    gets CWE-242
#> 16 RC3004           format-string CWE-134
#> 17 RC3005     c-command-injection  CWE-78
#> 19 RC1009                zip-slip  CWE-22
#> 20 RC1010    tls-verification-off CWE-295
#> 24 RC1014               shiny-xss  CWE-79
#> 25 RC1015                    ssrf CWE-918
```
