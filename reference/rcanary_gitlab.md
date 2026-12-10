# Convert a scan result to GitLab SAST JSON

GitLab reads this report through \`artifacts:reports:sast\`.

## Usage

``` r
rcanary_gitlab(result)
```

## Arguments

- result:

  A \`rcanary_result\`.

## Value

A list shaped like a GitLab SAST report.

## Examples

``` r
result <- rcanary_scan(tempdir(), quiet = TRUE)
#> Warning: PCRE error
#>  'match limit exceeded'
#>  for element 1
rcanary_gitlab(result)$version
#> [1] "15.0.0"
```
