# Changelog

## rcanary 0.7.0

- [`rcanary_slice()`](https://rootcoder007.github.io/rcanary/reference/rcanary_slice.md)
  gains `control = TRUE`: it now carries the `if` conditions and loop
  headers that guard the target, as a conservative backward walk of the
  CFG. `control = FALSE` returns the previous data-only slice.
- [`rcanary_facts()`](https://rootcoder007.github.io/rcanary/reference/rcanary_facts.md)
  and
  [`rcanary_query()`](https://rootcoder007.github.io/rcanary/reference/rcanary_query.md)
  expose the parsed facts as a table (call, assignment, function,
  symbol) so code can be searched without writing a rule.

## rcanary 0.6.0

- The SCA check reads Python pins as well: `requirements.txt` (`==`
  only; a range is not a release), `poetry.lock`, `uv.lock` and
  `Pipfile.lock`. Each package is queried against OSV with its own
  ecosystem (CRAN or PyPI), which is the mcp/wcmatch class of pinned
  transitive dependency.

## rcanary 0.5.0

- [`rcanary_sca()`](https://rootcoder007.github.io/rcanary/reference/rcanary_sca.md)
  checks declared dependencies against the OSV database: `DESCRIPTION`
  constraints and `renv.lock` pins, one row per advisory with the OSV
  id, summary, severity and fixed versions. Opt-in, needs `jsonlite` and
  network; every failure path returns an empty frame.
- `rcanary sca [PATH]` exposes the same check on the command line and
  exits 1 when an advisory is reported.
- A test now fails if `Imports` grows beyond `stats` and `utils`, so the
  package cannot acquire a pinned transitive dependency.

## rcanary 0.4.0

- Eight more R rules: zip-slip in
  [`untar()`](https://rdrr.io/r/utils/untar.html)/[`unzip()`](https://rdrr.io/r/utils/unzip.html)
  (RC1009), disabled TLS verification (RC1010), a predictable RNG
  building a secret (RC1011), a shared temporary directory (RC1012), a
  world-writable mode (RC1013), request data rendered as HTML (RC1014),
  request data controlling an outbound URL (RC1015), and request data
  controlling a regex (RC1016).
- [`htmltools::htmlEscape()`](https://rstudio.github.io/htmltools/reference/htmlEscape.html)
  clears the HTML taint.

## rcanary 0.3.0

- Control-flow graph for R functions and top-level scripts: sequence,
  `if`, `for`, `while`, `repeat`,
  [`break`](https://rdrr.io/r/base/Control.html),
  [`next`](https://rdrr.io/r/base/Control.html), `return` and
  [`{ }`](https://rdrr.io/r/base/Paren.html).
- Reaching-definition analysis over the CFG, so a slice distinguishes a
  variable’s live definition from an overwritten one.
- `rcanary_slice(path, line, col)` and `rcanary slice PATH:LINE[:COL]`
  return the statements whose definitions reach a position. This is a
  data slice; control dependence is not included yet.

## rcanary 0.2.0

- C/C++ extractor for `src/` and `inst/include/`: `gets()` (RC3001),
  unbounded `strcpy()`/`strcat()` (RC3002), unbounded
  [`sprintf()`](https://rdrr.io/r/base/sprintf.html) (RC3003),
  non-literal `printf()`/`Rprintf()` format strings (RC3004),
  non-literal [`system()`](https://rdrr.io/r/base/system.html)/`popen()`
  commands (RC3005), and `mktemp()`/`tmpnam()` (RC3006).
- The extractor blanks comments and string contents before matching, so
  a sink named inside a comment or a literal is not a finding.
- [`rcanary_scan()`](https://rootcoder007.github.io/rcanary/reference/rcanary_scan.md)
  now scans R and C/C++ sources in one pass and returns both in
  `$files`.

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
