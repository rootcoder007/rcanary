# Changelog

## quarry 0.1.0

First release.

- [`quarry_scan()`](https://rootcoder007.github.io/quarry/reference/quarry_scan.md)
  parses R, R Markdown, Quarto and Sweave sources and reports findings
  from eleven rules covering command injection, eval injection, SQL
  injection, path traversal, unsafe deserialization, hardcoded
  credentials, weak hashing, and four R package hygiene problems.
- Taint is tracked through assignments, pipes, member access, local
  function calls and across files in the same package.
- [`quarry_sarif()`](https://rootcoder007.github.io/quarry/reference/quarry_sarif.md)
  emits SARIF 2.1.0 that GitHub code scanning accepts;
  [`quarry_gitlab()`](https://rootcoder007.github.io/quarry/reference/quarry_gitlab.md)
  emits a GitLab SAST report;
  [`quarry_cli()`](https://rootcoder007.github.io/quarry/reference/quarry_main.md)
  also writes plain text and GitHub workflow annotations.
- `# quarry: ignore` and `# quarry: ignore-file` suppress findings by
  rule.
- No runtime dependencies beyond base R.
