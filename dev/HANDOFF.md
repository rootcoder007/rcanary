# quarry handoff

## Where

- Local: `/Volumes/VSR/rootcoderfiles/quarry`
- Public: <https://github.com/rootcoder007/quarry>
- Package name: `quarry` (CLI `quarry`; R functions `quarry_scan()`, `quarry_rules()`, `quarry_sarif()`, `quarry_gitlab()`, `quarry_parse()`, `quarry_main()` / `quarry_cli()`)
- Licence: proprietary, all rights reserved (`License: file LICENSE`). CRAN cannot accept it while this is the licence.

## State

Version 0.1.0 on `main`, commit `866106f`.

Built and tested locally:

- 12 rules: RQ1001 command injection, RQ1002 eval injection, RQ1003 SQL
  injection, RQ1004 path traversal, RQ1005 unsafe deserialization, RQ1006
  hardcoded secret, RQ1007 weak hash, RQ1008 dynamic C++ compilation,
  RQ2001 setwd, RQ2002 library/require, RQ2003 attach, RQ2004 `<<-`.
- Parser on `utils::getParseData()`, sibling order by source position,
  comments kept off-tree, Rmd/Quarto/Sweave chunk extraction with original
  line numbers.
- Flow-insensitive taint per scope, sanitizer-aware unions, inter-procedural
  summaries across files in the same package, depth cap 10, recursion guard.
- SARIF 2.1.0, GitLab SAST 15.0.0, GitHub annotations, JSON, text.
- `# quarry: ignore [RULES]` (own line or next line) and `ignore-file`.
- Test suite green locally (`testthat::test_local()`); R CMD check reaches
  0 errors / 0 warnings once testthat is present (the local check library
  lacked it) with notes only for the non-FOSS licence and the not-yet-live
  URLs.
- CI: R-CMD-check (5 OS/R cells), lint, goodpractice (gated on
  `failed_checks()`), coverage, pkgdown, self-scan with SARIF upload, srr.
  First push is queued behind the account's other running jobs.

## Known gaps

1. C/C++/Rcpp: only the R-side compilation sinks (`Rcpp::sourceCpp`,
   `cppFunction`, `evalCpp`, `inline::cfunction`) are modelled. There is no
   C/C++ extractor yet, so `strcpy`/`sprintf`/format-string defects in
   `src/*.cpp` are not analysed.
2. Flow-insensitive scopes over-approximate; no CFG/SSA.
3. CRAN is blocked by the proprietary licence. Options: dual licence
   (AGPL-3.0-or-later for the open core plus a commercial licence) or keep
   proprietary and distribute through GitHub/r-universe only.
4. srr's 50% threshold assumes a statistical package; all 68 general
   standards are reviewed (15 met, 53 N/A) and the workflow gates only on
   unreviewed tags.
5. Benchmark harness exists at `bench/bench.R`; no published numbers yet.

## Next units

- U1: C/C++ extractor for `src/` with CWE-120/134/242 rules, precision
  labelled, plus tests over Rcpp fixtures.
- U2: Rcpp call-site taint from R into `// [[Rcpp::export]]` functions.
- U3: Query API over the extracted facts (CodeQL-shaped select/where).
- U4: Benchmark job and a comparison table against flowR and Semgrep.
- U5: Licence decision (dual licence vs proprietary-only) and the CRAN
  consequence written down.

## Verify

```sh
Rscript -e 'testthat::test_local()'
Rscript -e 'lintr::lint_package()'
Rscript -e 'goodpractice::gp(".")'   # failed_checks() is the verdict
Rscript -e 'quarry::quarry_main()' --args scan R tests --min-level error
```

CI: <https://github.com/rootcoder007/quarry/actions>
