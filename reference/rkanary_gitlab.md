# Convert a scan result to GitLab SAST JSON

GitLab reads this report through \`artifacts:reports:sast\`.

## Usage

``` r
rkanary_gitlab(result)
```

## Arguments

- result:

  A \`rkanary_result\`.

## Value

A list shaped like a GitLab SAST report.

## Examples

``` r
result <- rkanary_scan(tempdir(), quiet = TRUE)
rkanary_gitlab(result)$version
#> [1] "15.0.0"
```
