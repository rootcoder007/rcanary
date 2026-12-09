# rcanary handoff

## Where

- Local: `/Volumes/VSR/rootcoderfiles/rcanary`
- Public: <https://github.com/rootcoder007/rcanary>
- Package name: `rcanary` (CLI `rcanary`; R functions `rcanary_scan()`, `rcanary_rules()`, `rcanary_sarif()`, `rcanary_gitlab()`, `rcanary_parse()`, `rcanary_main()` / `rcanary_cli()`)
- Licence: proprietary, all rights reserved (`License: file LICENSE`). CRAN cannot accept it while this is the licence.

## State

Version 0.1.0 on `main`, commit `866106f`.

Built and tested locally:

- 12 rules: RC1001 command injection, RC1002 eval injection, RC1003 SQL
  injection, RC1004 path traversal, RC1005 unsafe deserialization, RC1006
  hardcoded secret, RC1007 weak hash, RC1008 dynamic C++ compilation,
  RC2001 setwd, RC2002 library/require, RC2003 attach, RC2004 `<<-`.
- Parser on `utils::getParseData()`, sibling order by source position,
  comments kept off-tree, Rmd/Quarto/Sweave chunk extraction with original
  line numbers.
- Flow-insensitive taint per scope, sanitizer-aware unions, inter-procedural
  summaries across files in the same package, depth cap 10, recursion guard.
- SARIF 2.1.0, GitLab SAST 15.0.0, GitHub annotations, JSON, text.
- `# rcanary: ignore [RULES]` (own line or next line) and `ignore-file`.
- Test suite green locally (`testthat::test_local()`); R CMD check reaches
  0 errors / 0 warnings once testthat is present (the local check library
  lacked it) with notes only for the non-FOSS licence and the not-yet-live
  URLs.
- CI: R-CMD-check (5 OS/R cells), lint, goodpractice (gated on
  `failed_checks()`), coverage, pkgdown, self-scan with SARIF upload, srr.
  First push is queued behind the account's other running jobs.

## Known gaps

1. C/C++/Rcpp: the lexer covers `gets`, `strcpy`/`strcat`, `sprintf`,
   non-literal `printf`/`Rprintf`, `system`/`popen` and `mktemp` in `src/`
   and `inst/include/` (RC3001-RC3006). Still missing: argument taint from R
   into an exported Rcpp function (U2), types, macros, and function pointers.
2. Taint is still flow-insensitive; the CFG, reaching definitions and a
   data slice exist (rcanary_slice), but control dependence is not part of
   the slice and the taint engine does not yet use the CFG.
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
Rscript -e 'rcanary::rcanary_main()' scan R tests --min-level error
```

CI: <https://github.com/rootcoder007/rcanary/actions>