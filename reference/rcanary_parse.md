# Parse R source into a positioned syntax tree

Wraps [`parse`](https://rdrr.io/r/base/parse.html) and
[`getParseData`](https://rdrr.io/r/utils/getParseData.html) into a tree
the analyser can walk. Every node keeps its source position, so a
finding always points at the line and column that produced it.

## Usage

``` r
rcanary_parse(text, file = "<text>")
```

## Arguments

- text:

  A character vector of source lines, or one string.

- file:

  File name recorded on the tree and used in reports.

## Value

A \`rcanary_ast\` object.

## Examples

``` r
ast <- rcanary_parse("f <- function(x) system(x)", file = "demo.R")
ast$file
#> [1] "demo.R"
```
