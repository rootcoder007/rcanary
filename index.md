# rcanary

**Semantic code analysis for R.** RCanary parses R into a positioned
syntax tree, tracks taint from untrusted inputs to dangerous sinks, and
reports findings as SARIF 2.1.0 for GitHub code scanning, as a GitLab
SAST report, or as workflow annotations.

R has no CodeQL. RCanary is the CodeQL-shaped layer the ecosystem is
missing: facts extracted from real R syntax, rules mapped to CWE, and a
report every CI system already knows how to read. It is not a
reimplementation of CodeQL’s query language, and it does not pretend to
be one.

``` r

# from a checkout
install.packages(".", repos = NULL, type = "source")
```

## What it finds

| Rule | CWE | Severity | What it catches |
|----|----|----|----|
| RC1001 | CWE-78 | error | [`commandArgs()`](https://rdrr.io/r/base/commandArgs.html), [`Sys.getenv()`](https://rdrr.io/r/base/Sys.getenv.html), Shiny/Plumber input reaching [`system()`](https://rdrr.io/r/base/system.html), [`system2()`](https://rdrr.io/r/base/system2.html), `shell()`, [`pipe()`](https://rdrr.io/r/base/connections.html) |
| RC1002 | CWE-95 | error | Untrusted input, or `eval(parse())`, evaluated as R code |
| RC1003 | CWE-89 | error | Concatenated input reaching `DBI::dbGetQuery()`, `dbExecute()`, `dbSendQuery()` |
| RC1004 | CWE-22 | warning | Untrusted paths reaching [`read.csv()`](https://rdrr.io/r/utils/read.table.html), [`source()`](https://rdrr.io/r/base/source.html), [`unlink()`](https://rdrr.io/r/base/unlink.html), [`download.file()`](https://rdrr.io/r/utils/download.file.html) |
| RC1005 | CWE-502 | error | [`readRDS()`](https://rdrr.io/r/base/readRDS.html), [`load()`](https://rdrr.io/r/base/load.html), [`unserialize()`](https://rdrr.io/r/base/serialize.html) on untrusted data |
| RC1006 | CWE-798 | error | Credential literals assigned to `password`, `token`, `api_key` |
| RC1007 | CWE-327 | warning | MD5, SHA-1 and CRC32 |
| RC1008 | CWE-94 | error | [`Rcpp::sourceCpp()`](https://rdrr.io/pkg/Rcpp/man/sourceCpp.html), `cppFunction()`, `evalCpp()` and `inline::cfunction()` on untrusted code |
| RC1009 | CWE-22 | error | [`untar()`](https://rdrr.io/r/utils/untar.html) / [`unzip()`](https://rdrr.io/r/utils/unzip.html) on a tainted archive |
| RC1010 | CWE-295 | error | `ssl_verifypeer = 0` in httr/curl |
| RC1011 | CWE-330 | warning | [`sample()`](https://rdrr.io/r/base/sample.html) / [`runif()`](https://rdrr.io/r/stats/Uniform.html) building a secret |
| RC1012 | CWE-377 | warning | [`tempfile()`](https://rdrr.io/r/base/tempfile.html) in `/tmp` or a tainted directory |
| RC1013 | CWE-732 | warning | `Sys.chmod(mode = "0777")` |
| RC1014 | CWE-79 | error | `HTML()` on request data |
| RC1015 | CWE-918 | error | `httr`/`curl` URL from request data |
| RC1016 | CWE-1333 | warning | [`grepl()`](https://rdrr.io/r/base/grep.html) pattern from request data |
| RC3001 | CWE-242 | error | `gets()` |
| RC3002 | CWE-120 | warning | `strcpy()` / `strcat()` |
| RC3003 | CWE-120 | warning | [`sprintf()`](https://rdrr.io/r/base/sprintf.html) into a fixed buffer |
| RC3004 | CWE-134 | error | `printf()`/`Rprintf()` with a non-literal format |
| RC3005 | CWE-78 | error | [`system()`](https://rdrr.io/r/base/system.html)/`popen()` with a non-literal command |
| RC3006 | CWE-377 | warning | `mktemp()` / `tmpnam()` |
| RC2001 | CWE-668 | note | [`setwd()`](https://rdrr.io/r/base/getwd.html) in package code |
| RC2002 | CWE-710 | note | [`library()`](https://rdrr.io/r/base/library.html) / [`require()`](https://rdrr.io/r/base/library.html) in package code |
| RC2003 | CWE-710 | warning | [`attach()`](https://rdrr.io/r/base/attach.html) in package code |
| RC2004 | CWE-710 | note | `<<-` in package code |

[`rcanary_rules()`](https://rootcoder007.github.io/rcanary/reference/rcanary_rules.md)
returns the same table with full descriptions.

## Use it

``` sh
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

``` sh
Rscript -e 'rcanary::rcanary_main()' slice R/run.R:42
```

Known CVEs in declared dependencies (opt-in, OSV; R and Python
lockfiles):

``` sh
Rscript -e 'rcanary::rcanary_main()' sca .
```

``` r

rcanary_sca(".")   # package, version, OSV id, summary, severity, fixed
```

From R:

``` r

result <- rcanary_scan(".")
result                      # findings by file and line
rcanary_slice("R/run.R", 42) # statements that reach line 42
as.data.frame(result)       # the findings as a data frame
rcanary_sarif(result)        # the SARIF document
rcanary_gitlab(result)       # the GitLab SAST document
```

Exit status is `0` for a clean scan, `1` when anything is reported, and
`2` for a usage error, so a CI step needs no wrapper.

## GitHub Actions

``` yaml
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

The repository also ships a composite action, so the install and scan
steps collapse to:

``` yaml
      - uses: rootcoder007/rcanary@v0.1.0
        with:
          path: .
          sarif-file: rcanary.sarif
```

## GitLab

``` yaml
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

``` yaml
repos:
  - repo: https://github.com/rootcoder007/rcanary
    rev: v0.1.0
    hooks:
      - id: rcanary
```

## Suppress a finding

``` r

# rcanary: ignore RC1004
read.csv(user_path)

read.csv(user_path) # rcanary: ignore

# rcanary: ignore-file
```

A standalone comment clears the next line; a trailing comment clears its
own line. Name rule ids to suppress only those rules. Prefer a sanitizer
([`shQuote()`](https://rdrr.io/r/base/shQuote.html),
[`basename()`](https://rdrr.io/r/base/basename.html),
`DBI::dbQuoteString()`) over a suppression; the analyser understands all
three.

## Limits

- Flow-insensitive within a scope: a variable is tainted if any
  assignment to it is tainted. That over-approximates and can produce
  false positives when a variable is overwritten with clean data.
- Inter-procedural calls are followed through functions defined in the
  scanned package, with a depth cap of ten and a recursion guard. Calls
  into compiled code or another package return no taint.
- Sources are modelled, not discovered:
  [`commandArgs()`](https://rdrr.io/r/base/commandArgs.html),
  [`Sys.getenv()`](https://rdrr.io/r/base/Sys.getenv.html),
  [`readline()`](https://rdrr.io/r/base/readline.html),
  [`scan()`](https://rdrr.io/r/base/scan.html),
  [`menu()`](https://rdrr.io/r/utils/menu.html),
  [`file.choose()`](https://rdrr.io/r/base/file.choose.html),
  `readLines("stdin")`, and Shiny/Plumber request objects. Add a rule
  pack if your input layer is different.
- A control-flow graph, reaching definitions and a data slice exist
  ([`rcanary_slice()`](https://rootcoder007.github.io/rcanary/reference/rcanary_slice.md)).
  Control dependence is not part of the slice yet, the taint engine
  still over-approximates across assignments, and there is no points-to
  analysis.

## Lifecycle

`0.1.x` is the first series: the rule identifiers, the SARIF output and
the
[`rcanary_scan()`](https://rootcoder007.github.io/rcanary/reference/rcanary_scan.md)
interface are stable, and new rules are additive. The analysis engine
(flow-insensitive scopes, inter-procedural summaries) is expected to
gain a control-flow graph in a later minor release without changing the
report format. Breaking changes, if any, get a minor version bump and a
`NEWS.md` entry.

## Compared with

FlowR is a deeper dataflow framework: it has a full dataflow graph, a
call graph, program slicing, a signature database and IDE integrations.
Its linter ships 22+ rules, five of them tagged security, and can emit
SARIF. rcanary is not ahead on dataflow depth. It is ahead on security
semantics (CWE-mapped sources, sanitizers and sinks across R and C/C++),
on having no Node or Java dependency, on one-command CI packaging
(SARIF, GitLab SAST, pre-commit, exit codes), and on scanning Rcpp and
C/C++ in the same pass. FlowR is GPL-3, which rules it out inside a
proprietary product.

Semgrep lists R as experimental. Its R support is pattern matching, it
ships no R security rules, and it knows nothing about Shiny, Plumber,
DBI or Rcpp. C/C++ is generally available in the paid engine with
interfile dataflow; the community edition is single-function. rcanary
fills the R and Rcpp gap with a zero-dependency R package and covers
C/C++ in the same pass.

Where rcanary is behind: language breadth (Semgrep), dataflow depth and
slicing maturity (FlowR), and their years of test corpus.

## Dependency surface

The runtime dependency surface is `stats` and `utils`, with no
`Remotes`, and the test suite fails if `Imports` grows. That is
deliberate: a tool that pins a transitive dependency can hold a CVE open
upstream, which is the `mcp`/`wcmatch` class of Dependabot alert.
`jsonlite` is suggested only for the optional OSV check; tests and docs
use the other suggested packages.

## Development

``` sh
Rscript -e 'testthat::test_local()'
Rscript -e 'lintr::lint_package()'
R CMD build . && R CMD check --as-cran rcanary_0.1.0.tar.gz
```

Proprietary. All rights reserved; production use and redistribution
require a written licence. Licensing enquiries: <vsruhela@proton.me>.
Issues and rule proposals:
<https://github.com/rootcoder007/rcanary/issues>.
