# Program slice for a position in an R file

Builds the control-flow graph of the enclosing function and returns the
statements whose definitions reach the expression at \`line\` and
\`col\`. With \`control = TRUE\` the slice also carries the conditions
and loop headers that guard the target, using a conservative backward
walk of the CFG, so it over-approximates control dependence.

## Usage

``` r
rkanary_slice(path, line, col = 1L, control = TRUE)
```

## Arguments

- path:

  R source file.

- line:

  Line number inside the file.

- col:

  Column number. The first expression covering the position is used.

- control:

  Include the predicates that guard the target. Set to \`FALSE\` for the
  data slice only.

## Value

A data frame with \`line\`, \`col\` and \`text\`, one row per statement
in the slice.

## Examples

``` r
file <- tempfile(fileext = ".R")
writeLines(c("x <- commandArgs(TRUE)", "y <- 1", "system(x)"), file)
rkanary_slice(file, 3)
#>   line col                   text
#> 1    1   1 x <- commandArgs(TRUE)
#> 2    3   1              system(x)
```
