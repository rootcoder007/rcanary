# Check declared dependencies for known vulnerabilities

An opt-in software-composition check. It combines the dependencies
declared in \`DESCRIPTION\` and the versions pinned in \`renv.lock\`
with Python pins from \`requirements.txt\`, \`poetry.lock\`, \`uv.lock\`
and \`Pipfile.lock\`, then asks the OSV database (\<https://osv.dev\>)
for published vulnerabilities affecting those CRAN and PyPI packages. It
needs network access, the suggested \`jsonlite\` package and the system
\`curl\` binary; without them it returns no rows instead of failing.

## Usage

``` r
rcanary_sca(path = ".")
```

## Arguments

- path:

  A package directory or the path to a \`DESCRIPTION\` file.

## Value

A data.frame with columns \`package\`, \`version\`, \`id\` (the OSV
identifier), \`summary\`, \`severity\` and \`fixed\` (the versions that
repair the issue, or \`NA\`). Zero rows when nothing is found.

## Details

A locked version wins over a declared constraint, and a package declared
without a version is looked up as a whole rather than at one release.

## Examples

``` r
# A directory without DESCRIPTION or renv.lock has nothing to check,
# and no request is made.
findings <- rcanary_sca(tempdir())
nrow(findings)
#> [1] 0
```
