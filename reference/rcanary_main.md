# Command-line entry point

Runs `scan`, `rules` or `version` from
[`commandArgs()`](https://rdrr.io/r/base/commandArgs.html). The
installed \`exec/rcanary\` wrapper calls this function, and so does
\`Rscript -e 'rcanary::rcanary_main()' scan .\`.

## Usage

``` r
rcanary_main(args = commandArgs(trailingOnly = TRUE))

rcanary_cli(args = commandArgs(trailingOnly = TRUE))
```

## Arguments

- args:

  Character vector of arguments, as Rscript passes them.

## Value

\`rcanary_main()\` exits with a status; \`rcanary_cli()\` returns the
status as an integer so it can be tested.

## Examples

``` r
rcanary_cli("--version")
#> rcanary 0.1.0
#> [1] 0
```
