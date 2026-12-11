# Collect the facts of an R file

Parses one R file and flattens the parts of its syntax tree a reader
cares about into a table: the calls it makes, the assignments it
performs, the function literals it defines and the symbols it mentions.
Each row keeps the id of the node it came from and its source position,
so a row can be read next to the code that produced it.

## Usage

``` r
rkanary_facts(path)
```

## Arguments

- path:

  Path to an R source file.

## Value

A `data.frame` with one row per node and the columns `node` (integer
id), `parent` (integer id of the parent node), `type` (character),
`name` (character, `NA` where the node has no name), `line` and `col`
(integer positions) and `text` (the trimmed source line). The frame has
zero rows when the file does not parse.

## Details

The `type` column takes one of four values:

- call:

  A call expression, named after its callee.

- assignment:

  A binding made with `<-`, `=`, `<<-` or `->`, named after the variable
  it binds.

- function:

  A function literal, which has no name of its own, so `name` is `NA`.

- symbol:

  A variable mentioned outside of a callee position, named after the
  variable.

A file that does not parse yields the empty frame rather than an error,
so a query over unparseable code is still safe to run.

## Examples

``` r
path <- tempfile(fileext = ".R")
writeLines("total <- sum(1, 2)", path)
rkanary_facts(path)
#>   node parent       type  name line col               text
#> 1    1      3     symbol total    1   1 total <- sum(1, 2)
#> 2   21      0 assignment total    1   1 total <- sum(1, 2)
#> 3   19     21       call   sum    1  10 total <- sum(1, 2)
```
