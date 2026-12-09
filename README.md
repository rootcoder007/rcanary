<p align="center">
  <img src=".github/assets/rcanary.png" height="180" alt="The rcanary mark: a canary in flight, its wings traced with data-flow paths" />
</p>
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/wordmark-dark.png">
    <img src=".github/assets/wordmark-light.png" alt="rcanary: semantic code analysis" width="360">
  </picture>
</p>

<div align="center">

[![R-CMD-check](https://github.com/rootcoder007/rcanary/actions/workflows/R-CMD-check.yaml/badge.svg?branch=main)](https://github.com/rootcoder007/rcanary/actions/workflows/R-CMD-check.yaml)
[![lint](https://github.com/rootcoder007/rcanary/actions/workflows/lint.yaml/badge.svg?branch=main)](https://github.com/rootcoder007/rcanary/actions/workflows/lint.yaml)
[![self-scan](https://github.com/rootcoder007/rcanary/actions/workflows/self-scan.yaml/badge.svg?branch=main)](https://github.com/rootcoder007/rcanary/actions/workflows/self-scan.yaml)
[![R 4.1+](https://img.shields.io/badge/R-4.1%2B-276DC3)](DESCRIPTION)
[![Docs](https://img.shields.io/badge/docs-rootcoder007.github.io%2Frcanary-276DC3)](https://rootcoder007.github.io/rcanary/)

</div>

**Semantic code analysis for R.** RCanary parses R into a positioned syntax
tree, tracks taint from untrusted inputs to dangerous sinks, and reports
findings as SARIF 2.1.0 for GitHub code scanning, as a GitLab SAST report, or
as workflow annotations.

R has no CodeQL. RCanary is the CodeQL-shaped layer the ecosystem is missing:
facts extracted from real R syntax, rules mapped to CWE, and a report every
CI system already knows how to read. It is not a reimplementation of CodeQL's
query language, and it does not pretend to be one.

```r
# from a checkout
install.packages(".", repos = NULL, type = "source")
```

## What it finds

Twenty-six rules across R and C/C++, each mapped to a CWE: injection
(command, eval, SQL, Rcpp), path traversal and zip-slip, unsafe
deserialization, hardcoded credentials, broken hashes, disabled TLS, weak
RNG, temporary files and permissions, Shiny XSS, SSRF, ReDoS, the C
memory and format-string sinks, and four R package-hygiene checks.

The catalogue is data, not prose: `rcanary_rules()` returns every rule with
its CWE, severity and description, and `docs/CWE-COVERAGE.md` is the coverage
ledger. The table is deliberately not duplicated here.

## Use it

```sh
# whole package
Rscript -e 'rcanary::rcanary_main()' scan .

# one file, SARIF on stdout
Rscript -e 'rcanary::rcanary_main()' scan R/run.R --format sarif

# fail the build on errors only
Rscript -e 'rcanary::rcanary_main()' scan . --min-level error

# machine report
Rscript -e 'rcanary::rcanary_main()' scan . --format json --output rcanary.json
```

Slice a finding back to the statements that produce it:

```sh
Rscript -e 'rcanary::rcanary_main()' slice R/run.R:42
```

Known CVEs in declared dependencies (opt-in, OSV; R and Python lockfiles):

```sh
Rscript -e 'rcanary::rcanary_main()' sca .
```

```r
rcanary_sca(".")   # package, version, OSV id, summary, severity, fixed
```

From R:

```r
result <- rcanary_scan(".")
result                      # findings by file and line
rcanary_slice("R/run.R", 42) # statements that reach line 42
as.data.frame(result)       # the findings as a data frame
rcanary_sarif(result)        # the SARIF document
rcanary_gitlab(result)       # the GitLab SAST document
```

Exit status is `0` for a clean scan, `1` when anything is reported, and `2`
for a usage error, so a CI step needs no wrapper.

## GitHub Actions

```yaml
name: rcanary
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
      - run: Rscript -e 'install.packages("rcanary", repos = "https://cloud.r-project.org")'
      - run: |
          Rscript -e 'rcanary::rcanary_main()' scan . \
            --format sarif --output rcanary.sarif --exit-zero
      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: rcanary.sarif
```

The repository also ships a composite action, so the install and scan steps
collapse to:

```yaml
      - uses: rootcoder007/rcanary@v0.1.0
        with:
          path: .
          sarif-file: rcanary.sarif
```

## GitLab

```yaml
rcanary:
  image: r-base:4.5.3
  script:
    - Rscript -e 'install.packages("rcanary")'
    - Rscript -e 'rcanary::rcanary_main()' scan . --format gitlab --output gl-sast-report.json --exit-zero
  artifacts:
    reports:
      sast: gl-sast-report.json
```

## pre-commit

```yaml
repos:
  - repo: https://github.com/rootcoder007/rcanary
    rev: v0.1.0
    hooks:
      - id: rcanary
```

## Suppress a finding

```r
# rcanary: ignore RC1004
read.csv(user_path)

read.csv(user_path) # rcanary: ignore

# rcanary: ignore-file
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
- A control-flow graph, reaching definitions and a data slice exist
  (`rcanary_slice()`). Control dependence is not part of the slice yet, the
  taint engine still over-approximates across assignments, and there is no
  points-to analysis.

## Lifecycle

`0.1.x` is the first series: the rule identifiers, the SARIF output and the
`rcanary_scan()` interface are stable, and new rules are additive. The analysis
engine (flow-insensitive scopes, inter-procedural summaries) is expected to
gain a control-flow graph in a later minor release without changing the
report format. Breaking changes, if any, get a minor version bump and a
`NEWS.md` entry.

## Compared with

FlowR is a deeper dataflow framework: it has a full dataflow graph, a call
graph, program slicing, a signature database and IDE integrations. Its linter
ships 22+ rules, five of them tagged security, and can emit SARIF. rcanary is
not ahead on dataflow depth. It is ahead on security semantics (CWE-mapped
sources, sanitizers and sinks across R and C/C++), on having no Node or Java
dependency, on one-command CI packaging (SARIF, GitLab SAST, pre-commit, exit
codes), and on scanning Rcpp and C/C++ in the same pass. FlowR is GPL-3, which
rules it out inside a proprietary product.

Semgrep lists R as experimental. Its R support is pattern matching, it ships no
R security rules, and it knows nothing about Shiny, Plumber, DBI or Rcpp. C/C++
is generally available in the paid engine with interfile dataflow; the
community edition is single-function. rcanary fills the R and Rcpp gap with a
zero-dependency R package and covers C/C++ in the same pass.

Where rcanary is behind: language breadth (Semgrep), dataflow depth and slicing
maturity (FlowR), and their years of test corpus.

## Dependency surface

The runtime dependency surface is `stats` and `utils`, with no `Remotes`, and
the test suite fails if `Imports` grows. That is deliberate: a tool that pins
a transitive dependency can hold a CVE open upstream, which is the
`mcp`/`wcmatch` class of Dependabot alert. `jsonlite` is suggested only for the
optional OSV check; tests and docs use the other suggested packages.

## Development

```sh
Rscript -e 'testthat::test_local()'
Rscript -e 'lintr::lint_package()'
R CMD build . && R CMD check --as-cran rcanary_0.1.0.tar.gz
```

Proprietary. All rights reserved; production use and redistribution require a
written licence. Licensing enquiries: <vsruhela@proton.me>. Issues and rule
proposals: <https://github.com/rootcoder007/rcanary/issues>.