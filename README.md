# quarry

**Semantic code analysis for R.** Quarry parses R into a positioned syntax
tree, tracks taint from untrusted inputs to dangerous sinks, and reports
findings as SARIF 2.1.0 for GitHub code scanning, as a GitLab SAST report, or
as workflow annotations.

R has no CodeQL. Quarry is the CodeQL-shaped layer the ecosystem is missing:
facts extracted from real R syntax, rules mapped to CWE, and a report every
CI system already knows how to read. It is not a reimplementation of CodeQL's
query language, and it does not pretend to be one.

```r
# from a checkout
install.packages(".", repos = NULL, type = "source")
```

## What it finds

| Rule | CWE | Severity | What it catches |
|---|---|---|---|
| RQ1001 | CWE-78 | error | `commandArgs()`, `Sys.getenv()`, Shiny/Plumber input reaching `system()`, `system2()`, `shell()`, `pipe()` |
| RQ1002 | CWE-95 | error | Untrusted input, or `eval(parse())`, evaluated as R code |
| RQ1003 | CWE-89 | error | Concatenated input reaching `DBI::dbGetQuery()`, `dbExecute()`, `dbSendQuery()` |
| RQ1004 | CWE-22 | warning | Untrusted paths reaching `read.csv()`, `source()`, `unlink()`, `download.file()` |
| RQ1005 | CWE-502 | error | `readRDS()`, `load()`, `unserialize()` on untrusted data |
| RQ1006 | CWE-798 | error | Credential literals assigned to `password`, `token`, `api_key` |
| RQ1007 | CWE-327 | warning | MD5, SHA-1 and CRC32 |
| RQ1008 | CWE-94 | error | `Rcpp::sourceCpp()`, `cppFunction()`, `evalCpp()` and `inline::cfunction()` on untrusted code |
| RQ2001 | CWE-668 | note | `setwd()` in package code |
| RQ2002 | CWE-710 | note | `library()` / `require()` in package code |
| RQ2003 | CWE-710 | warning | `attach()` in package code |
| RQ2004 | CWE-710 | note | `<<-` in package code |

`quarry_rules()` returns the same table with full descriptions.

## Use it

```sh
# whole package
Rscript -e 'quarry::quarry_main()' --args scan .

# one file, SARIF on stdout
Rscript -e 'quarry::quarry_main()' --args scan R/run.R --format sarif

# fail the build on errors only
Rscript -e 'quarry::quarry_main()' --args scan . --min-level error

# machine report
Rscript -e 'quarry::quarry_main()' --args scan . --format json --output quarry.json
```

From R:

```r
result <- quarry_scan(".")
result                      # findings by file and line
as.data.frame(result)       # the findings as a data frame
quarry_sarif(result)        # the SARIF document
quarry_gitlab(result)       # the GitLab SAST document
```

Exit status is `0` for a clean scan, `1` when anything is reported, and `2`
for a usage error, so a CI step needs no wrapper.

## GitHub Actions

```yaml
name: quarry
on: [push, pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: r-lib/actions/setup-r@v2
      - run: Rscript -e 'install.packages("quarry", repos = "https://cloud.r-project.org")'
      - run: |
          Rscript -e 'quarry::quarry_main()' --args scan . \
            --format sarif --output quarry.sarif --exit-zero
      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: quarry.sarif
```

The repository also ships a composite action, so the install and scan steps
collapse to:

```yaml
      - uses: rootcoder007/quarry@v0.1.0
        with:
          path: .
          sarif-file: quarry.sarif
```

## GitLab

```yaml
quarry:
  image: r-base:4.5.3
  script:
    - Rscript -e 'install.packages("quarry")'
    - Rscript -e 'quarry::quarry_main()' --args scan . --format gitlab --output gl-sast-report.json --exit-zero
  artifacts:
    reports:
      sast: gl-sast-report.json
```

## pre-commit

```yaml
repos:
  - repo: https://github.com/rootcoder007/quarry
    rev: v0.1.0
    hooks:
      - id: quarry
```

## Suppress a finding

```r
# quarry: ignore RQ1004
read.csv(user_path)

read.csv(user_path) # quarry: ignore

# quarry: ignore-file
```

A standalone comment clears the next line; a trailing comment clears its own
line. Name rule ids to suppress only those rules. Prefer a sanitizer
(`shQuote()`, `basename()`, `DBI::dbQuoteString()`) over a suppression; the
analyser understands all three.

## Limits

- Flow-insensitive within a scope: a variable is tainted if any assignment to
  it is tainted. That over-approximates and can produce false positives when a
  variable is overwritten with clean data.
- Inter-procedural calls are followed through functions defined in the scanned
  package, with a depth cap of ten and a recursion guard. Calls into compiled
  code or another package return no taint.
- Sources are modelled, not discovered: `commandArgs()`, `Sys.getenv()`,
  `readline()`, `scan()`, `menu()`, `file.choose()`, `readLines("stdin")`,
  and Shiny/Plumber request objects. Add a rule pack if your input layer is
  different.
- No control-flow graph, no SSA, no points-to analysis. Those are the next
  versions, and the ceiling is named in the code.

## Lifecycle

`0.1.x` is the first series: the rule identifiers, the SARIF output and the
`quarry_scan()` interface are stable, and new rules are additive. The analysis
engine (flow-insensitive scopes, inter-procedural summaries) is expected to
gain a control-flow graph in a later minor release without changing the
report format. Breaking changes, if any, get a minor version bump and a
`NEWS.md` entry.

## Development

```sh
Rscript -e 'testthat::test_local()'
Rscript -e 'lintr::lint_package()'
R CMD build . && R CMD check --as-cran quarry_0.1.0.tar.gz
```

Proprietary. All rights reserved; production use and redistribution require a
written licence. Licensing enquiries: <vsruhela@proton.me>. Issues and rule
proposals: <https://github.com/rootcoder007/quarry/issues>.