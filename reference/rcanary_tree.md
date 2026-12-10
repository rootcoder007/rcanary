# Parse source text with a vendored tree-sitter grammar

Returns the node table of the syntax tree. It is the structure the query
rules match against and is useful when writing a new rule.

## Usage

``` r
rcanary_tree(text, lang)
```

## Arguments

- text:

  Source text, one string or a character vector of lines.

- lang:

  A grammar name;
  [`rcanary_languages()`](https://rootcoder007.github.io/rcanary/reference/rcanary_languages.md)
  lists them.

## Value

A data frame with one row per node, in pre-order: `id`, `parent`,
`line`, `col`, `end_line`, `end_col`, `start_byte`, `end_byte`, `named`,
`type` and `field`.

## Examples

``` r
nodes <- rcanary_tree("os.system(cmd)", "python")
nodes[nodes$named, c("type", "field")]
#>            type     field
#> 1        module      <NA>
#> 2          call      <NA>
#> 3     attribute  function
#> 4    identifier    object
#> 6    identifier attribute
#> 7 argument_list arguments
#> 9    identifier      <NA>
```
