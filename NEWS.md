# quarry 0.1.0

First release.

* `quarry_scan()` parses R, R Markdown, Quarto and Sweave sources and reports
  findings from eleven rules covering command injection, eval injection, SQL
  injection, path traversal, unsafe deserialization, hardcoded credentials,
  weak hashing, and four R package hygiene problems.
* Taint is tracked through assignments, pipes, member access, local function
  calls and across files in the same package.
* `quarry_sarif()` emits SARIF 2.1.0 that GitHub code scanning accepts;
  `quarry_gitlab()` emits a GitLab SAST report; `quarry_cli()` also writes
  plain text and GitHub workflow annotations.
* `# quarry: ignore` and `# quarry: ignore-file` suppress findings by rule.
* No runtime dependencies beyond base R.
