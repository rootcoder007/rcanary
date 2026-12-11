# Command-line entry point

Runs `scan`, `rules` or `version` from
[`commandArgs()`](https://rdrr.io/r/base/commandArgs.html). The
installed \`exec/rkanary\` wrapper calls this function, and so does
\`Rscript -e 'rkanary::rkanary_main()' scan .\`.

## Usage

``` r
rkanary_main(args = commandArgs(trailingOnly = TRUE))

rkanary_cli(args = commandArgs(trailingOnly = TRUE))
```

## Arguments

- args:

  Character vector of arguments, as Rscript passes them.

## Value

\`rkanary_main()\` exits with a status; \`rkanary_cli()\` returns the
status as an integer so it can be tested.

## Examples

``` r
rkanary_cli("--version")
#> rkanary 0.0.1
#> [1] 0
```
