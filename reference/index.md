# Package index

## Scan

Run the analyser.

- [`rcanary_scan()`](https://rootcoder007.github.io/rcanary/reference/rcanary_scan.md)
  : Scan R code for security and package-hygiene findings

## Rules and reports

The catalogue, CWE coverage and the output formats.

- [`rcanary_rules()`](https://rootcoder007.github.io/rcanary/reference/rcanary_rules.md)
  : Rule catalogue
- [`rcanary_cwe()`](https://rootcoder007.github.io/rcanary/reference/rcanary_cwe.md)
  : CWE coverage
- [`rcanary_sarif()`](https://rootcoder007.github.io/rcanary/reference/rcanary_sarif.md)
  : Convert a scan result to SARIF 2.1.0
- [`rcanary_gitlab()`](https://rootcoder007.github.io/rcanary/reference/rcanary_gitlab.md)
  : Convert a scan result to GitLab SAST JSON

## Dependencies

Known CVEs in declared dependencies, through OSV.

- [`rcanary_sca()`](https://rootcoder007.github.io/rcanary/reference/rcanary_sca.md)
  : Check declared dependencies for known vulnerabilities

## Query the facts

Search the parsed nodes without writing a rule.

- [`rcanary_facts()`](https://rootcoder007.github.io/rcanary/reference/rcanary_facts.md)
  : Collect the facts of an R file
- [`rcanary_query()`](https://rootcoder007.github.io/rcanary/reference/rcanary_query.md)
  : Query the facts of an R file

## Syntax tree and slices

Parse R into a positioned tree, and slice a position back to its
definitions.

- [`rcanary_parse()`](https://rootcoder007.github.io/rcanary/reference/rcanary_parse.md)
  : Parse R source into a positioned syntax tree
- [`rcanary_slice()`](https://rootcoder007.github.io/rcanary/reference/rcanary_slice.md)
  : Program slice for a position in an R file

## Other languages

Tree-sitter node tables and the languages rcanary reads.

- [`rcanary_tree()`](https://rootcoder007.github.io/rcanary/reference/rcanary_tree.md)
  : Parse source text with a vendored tree-sitter grammar
- [`rcanary_languages()`](https://rootcoder007.github.io/rcanary/reference/rcanary_languages.md)
  : Languages rcanary reads

## Command line

The CLI entry points.

- [`rcanary_main()`](https://rootcoder007.github.io/rcanary/reference/rcanary_main.md)
  [`rcanary_cli()`](https://rootcoder007.github.io/rcanary/reference/rcanary_main.md)
  : Command-line entry point
