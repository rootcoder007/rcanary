# Convert a scan result to GitLab SAST JSON

GitLab reads this report through \`artifacts:reports:sast\`.

## Usage

``` r
quarry_gitlab(result)
```

## Arguments

- result:

  A \`quarry_result\`.

## Value

A list shaped like a GitLab SAST report.

## Examples

``` r
result <- quarry_scan(tempdir(), quiet = TRUE)
quarry_gitlab(result)$version
#> [1] "15.0.0"
```
