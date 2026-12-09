# Package index

## Scan

Run the analyser.

- [`rcanary_scan()`](https://rootcoder007.github.io/rcanary/reference/rcanary_scan.md)
  : Scan R code for security and package-hygiene findings

## Rules and reports

The catalogue and the output formats.

- [`rcanary_rules()`](https://rootcoder007.github.io/rcanary/reference/rcanary_rules.md)
  : Rule catalogue
- [`rcanary_sarif()`](https://rootcoder007.github.io/rcanary/reference/rcanary_sarif.md)
  : Convert a scan result to SARIF 2.1.0
- [`rcanary_gitlab()`](https://rootcoder007.github.io/rcanary/reference/rcanary_gitlab.md)
  : Convert a scan result to GitLab SAST JSON

## Dependencies

Known CVEs in declared dependencies, through OSV.

- [`rcanary_sca()`](https://rootcoder007.github.io/rcanary/reference/rcanary_sca.md)
  : Check declared dependencies for known vulnerabilities

## Syntax tree and slices

Parse R into a positioned tree, and slice a position back to its
definitions.

- [`rcanary_parse()`](https://rootcoder007.github.io/rcanary/reference/rcanary_parse.md)
  : Parse R source into a positioned syntax tree
- [`rcanary_slice()`](https://rootcoder007.github.io/rcanary/reference/rcanary_slice.md)
  : Program slice for a position in an R file

## Command line

The CLI entry points.

- [`rcanary_main()`](https://rootcoder007.github.io/rcanary/reference/rcanary_main.md)
  [`rcanary_cli()`](https://rootcoder007.github.io/rcanary/reference/rcanary_main.md)
  : Command-line entry point
