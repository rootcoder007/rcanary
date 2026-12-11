# Query the facts of an R file

Reads one R file with
[`rkanary_facts`](https://rootcoder007.github.io/rkanary/reference/rkanary_facts.md)
and keeps the rows that match. Both filters are optional and both are
case-sensitive, so `name = "System"` does not match a call to `system`.
An unknown `type` is not an error: it matches nothing and the result has
zero rows.

## Usage

``` r
rkanary_query(path, type = NULL, name = NULL)
```

## Arguments

- path:

  Path to an R source file.

- type:

  Optional character vector of node types to keep, drawn from `"call"`,
  `"assignment"`, `"function"` and `"symbol"`.

- name:

  Optional character vector of names to keep, matched against function
  and variable names exactly.

## Value

A `data.frame` with the columns documented in
[`rkanary_facts`](https://rootcoder007.github.io/rkanary/reference/rkanary_facts.md),
holding only the rows that match both filters. The frame has zero rows
when nothing matches, when the type is unknown, or when the file does
not parse.

## Examples

``` r
path <- tempfile(fileext = ".R")
writeLines("total <- sum(1, 2)", path)
rkanary_query(path, type = "call")
#>   node parent type name line col               text
#> 1   19     21 call  sum    1  10 total <- sum(1, 2)
rkanary_query(path, type = "assignment", name = "total")
#>   node parent       type  name line col               text
#> 1   21      0 assignment total    1   1 total <- sum(1, 2)
```
