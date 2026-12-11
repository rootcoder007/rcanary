# Package index

## Scan

Run the analyser.

- [`rkanary_scan()`](https://rootcoder007.github.io/rkanary/reference/rkanary_scan.md)
  : Scan R code for security and package-hygiene findings

## Rules and reports

The catalogue, CWE coverage and the output formats.

- [`rkanary_rules()`](https://rootcoder007.github.io/rkanary/reference/rkanary_rules.md)
  : Rule catalogue
- [`rkanary_cwe()`](https://rootcoder007.github.io/rkanary/reference/rkanary_cwe.md)
  : CWE coverage
- [`rkanary_sarif()`](https://rootcoder007.github.io/rkanary/reference/rkanary_sarif.md)
  : Convert a scan result to SARIF 2.1.0
- [`rkanary_gitlab()`](https://rootcoder007.github.io/rkanary/reference/rkanary_gitlab.md)
  : Convert a scan result to GitLab SAST JSON

## Dependencies

Known CVEs in declared dependencies, through OSV.

- [`rkanary_sca()`](https://rootcoder007.github.io/rkanary/reference/rkanary_sca.md)
  : Check declared dependencies for known vulnerabilities

## Query the facts

Search the parsed nodes without writing a rule.

- [`rkanary_facts()`](https://rootcoder007.github.io/rkanary/reference/rkanary_facts.md)
  : Collect the facts of an R file
- [`rkanary_query()`](https://rootcoder007.github.io/rkanary/reference/rkanary_query.md)
  : Query the facts of an R file

## Syntax tree and slices

Parse R into a positioned tree, and slice a position back to its
definitions.

- [`rkanary_parse()`](https://rootcoder007.github.io/rkanary/reference/rkanary_parse.md)
  : Parse R source into a positioned syntax tree
- [`rkanary_slice()`](https://rootcoder007.github.io/rkanary/reference/rkanary_slice.md)
  : Program slice for a position in an R file

## Other languages

Tree-sitter node tables and the languages rkanary reads.

- [`rkanary_tree()`](https://rootcoder007.github.io/rkanary/reference/rkanary_tree.md)
  : Parse source text with a vendored tree-sitter grammar
- [`rkanary_languages()`](https://rootcoder007.github.io/rkanary/reference/rkanary_languages.md)
  : Languages rkanary reads

## Command line

The CLI entry points.

- [`rkanary_main()`](https://rootcoder007.github.io/rkanary/reference/rkanary_main.md)
  [`rkanary_cli()`](https://rootcoder007.github.io/rkanary/reference/rkanary_main.md)
  : Command-line entry point
