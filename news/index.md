# Changelog

## rcanary 0.1.1

- Renamed the package, CLI and GitHub repository from quarry to rcanary;
  `quarry` is taken on PyPI, npm and crates.io. Exported functions are
  now `rcanary_*()`, rule ids are `RC1001`…`RC2004`, and suppression
  comments read `# rcanary: ignore`.

## rcanary 0.1.0

First release.

- [`rcanary_scan()`](https://rootcoder007.github.io/rcanary/reference/rcanary_scan.md)
  parses R, R Markdown, Quarto and Sweave sources and reports findings
  from eleven rules covering command injection, eval injection, SQL
  injection, path traversal, unsafe deserialization, hardcoded
  credentials, weak hashing, and four R package hygiene problems.
- Taint is tracked through assignments, pipes, member access, local
  function calls and across files in the same package.
- [`rcanary_sarif()`](https://rootcoder007.github.io/rcanary/reference/rcanary_sarif.md)
  emits SARIF 2.1.0 that GitHub code scanning accepts;
  [`rcanary_gitlab()`](https://rootcoder007.github.io/rcanary/reference/rcanary_gitlab.md)
  emits a GitLab SAST report;
  [`rcanary_cli()`](https://rootcoder007.github.io/rcanary/reference/rcanary_main.md)
  also writes plain text and GitHub workflow annotations.
- `# rcanary: ignore` and `# rcanary: ignore-file` suppress findings by
  rule.
- No runtime dependencies beyond base R.
