# Scan R code for security and package-hygiene findings

Parses every R, R Markdown, Quarto and Sweave file under \`path\`,
propagates taint from untrusted inputs to dangerous sinks, and returns
findings ordered by file and line.

## Usage

``` r
rcanary_scan(
  path = ".",
  include = NULL,
  exclude = NULL,
  min_level = "note",
  ignore = TRUE,
  exclude_path = NULL,
  quiet = TRUE,
  quality = FALSE
)
```

## Arguments

- path:

  A file or directory. Directories are searched recursively.

- include:

  Character vector of rule ids to keep. \`NULL\` keeps all.

- exclude:

  Character vector of rule ids to drop.

- min_level:

  Lowest level to report: \`"note"\`, \`"warning"\` or \`"error"\`.

- ignore:

  Honour \`# rcanary: ignore\` comments. Defaults to \`TRUE\`.

- exclude_path:

  Regular expression of paths to skip.

- quiet:

  Suppress progress messages.

- quality:

  Also run the code-quality rules (`profile == "quality"` in
  [`rcanary_rules`](https://rootcoder007.github.io/rcanary/reference/rcanary_rules.md)):
  complexity, style, documentation and design checks that report on most
  code bases. Rules named in `include` always run.

## Value

A \`rcanary_result\`: a list with \`findings\`, \`files\`, \`errors\`,
`rules` and `checklist`. `checklist` lists the weaknesses no static
check can decide; they need confirmation by a person and are never
reported as passed. \`as.data.frame()\` returns the findings.

## Examples

``` r
dir <- tempfile()
dir.create(dir)
writeLines("f <- function(x) system(x)", file.path(dir, "a.R"))
result <- rcanary_scan(dir, quiet = TRUE)
result$findings$rule
#> character(0)
```
