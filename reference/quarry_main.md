# Command-line entry point

Runs `scan`, `rules` or `version` from
[`commandArgs()`](https://rdrr.io/r/base/commandArgs.html). The
installed \`exec/quarry\` wrapper calls this function, and so does
\`Rscript -e 'quarry::quarry_main()' scan .\`.

## Usage

``` r
quarry_main(args = commandArgs(trailingOnly = TRUE))

quarry_cli(args = commandArgs(trailingOnly = TRUE))
```

## Arguments

- args:

  Character vector of arguments, as Rscript passes them.

## Value

\`quarry_main()\` exits with a status; \`quarry_cli()\` returns the
status as an integer so it can be tested.

## Examples

``` r
quarry_cli("--version")
#> quarry 0.1.0
#> [1] 0
```
