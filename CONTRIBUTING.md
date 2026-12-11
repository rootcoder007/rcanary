# Contributing to rkanary

## Layout

| Path | What |
|----|----|
| `R/ast.R` | the R parser on [`utils::getParseData()`](https://rdrr.io/r/utils/getParseData.html): node table, lookups by node id |
| `R/taint.R`, `R/cfg.R` | the R taint engine (sources, sinks, sanitizers, inter-procedural summaries) and the control-flow graph behind [`rkanary_slice()`](https://rootcoder007.github.io/rkanary/reference/rkanary_slice.md) |
| `R/cpp.R` | the C/C++ lexer rules and the taint of exported Rcpp functions |
| `R/engine.R` | language registry, discovery, the rule loader, masking and the detector kinds |
| `R/xfile.R` | whole-repository checks used by `xfile` detectors |
| `R/sca.R` | dependency checks against OSV ([`rkanary_sca()`](https://rootcoder007.github.io/rkanary/reference/rkanary_sca.md)) |
| `R/cwe.R` | [`rkanary_cwe()`](https://rootcoder007.github.io/rkanary/reference/rkanary_cwe.md) and the checklist attached to every scan result |
| `src/ts/` | the vendored tree-sitter runtime and 14 grammars; `src/ts/PINS` has the upstream commits, `inst/COPYRIGHTS` the licences |
| `src/rcts.c` | the `.Call` surface over tree-sitter |
| `inst/rules/*.dcf` | the rules (generated from `dev/cwe/specs`, see below); `builtin.dcf` holds the 26 original rules, whose checks live in `R/taint.R` and `R/cpp.R` |
| `inst/cwe/` | CWE ids, names and abstraction from MITRE’s research view, with the CWE terms of use |
| `dev/cwe/specs/*.spec` | the source of the rules, one block per rule |
| `dev/tools/gen-rules.R` | specs + `dev/cwe/plan.tsv` + MITRE’s CSV -\> `inst/rules/*.dcf`, `inst/cwe/cwe.tsv` |
| `dev/tools/check-rules.R` | runs the bad and good examples of chosen rule families |
| `dev/tools/vendor-ts.sh` | re-vendors the tree-sitter grammars |
| `dev/build-rule-docs.R` | `docs/rules/<slug>.md`, `docs/CWE-COVERAGE.md` and the README coverage section |

## Writing a rule

Rules are written in `dev/cwe/specs/<family>.spec` and generated into
`inst/rules/`; edit the spec, never the `.dcf`.

    family: r          # output inst/rules/r.dcf
    base: 4000         # new ids are the next free RCnnnn above this

    @ slug key=value ...   # keys: lang= (test language), file= (test file),
                           # cwe= (claim these CWEs instead of the slug's rows),
                           # also= (claim more CWEs), precision=, level=,
                           # profile=quality
    <langs> <kind> <body>  # a detector; continuation lines are indented
    sink: pkg::name:ARGS   # R taint sink (ARGS: positions, names or *)
    sanitizer: pkg::name   # clears this rule's taint kind
    kind: <taint kind>     # share a builtin kind instead of the rule id
    bad: code              # must fire; a pilcrow is a newline
    good: code             # must not fire; "-" for none; "==> path <==" lines split files

Detector kinds: `q` a tree-sitter query (`@hit` capture; `#match?`,
`#eq?`, `#any-of?` and their negations), `re` a PCRE over comment-masked
text, `rc` the same with string contents blanked (quotes kept), `raw`
unmasked, `flow` line-based taint (`SRC => SINK || SAN`), `path` and
`absent` regexes over relative paths, `xfile NAME` a check from
`R/xfile.R`. Any body may end in `!! RE` (the file must not match) and
`&& RE` (the file must match).

Id ranges: builtin RC1001-RC3006, r RC4001+, both RC4601+, c RC5001+,
web RC6001+, java RC6401+, misc RC6801+, config RC7001+, xfile RC7501+,
repo RC7701+, hw RC8001+.

A regex detector runs on every file of its languages: write repeats as
possessive (`++`, `*+`) or atomic (`(?>...)`) groups, so that ordinary
code cannot drive PCRE past its match limit.

## Design decisions

- Rules are generated from specs so that some 770 rules stay reviewable
  as one line per detector; the generated `.dcf` is what ships and what
  [`rkanary_rules()`](https://rootcoder007.github.io/rkanary/reference/rkanary_rules.md)
  reads.
- Most detectors are regular expressions over masked source rather than
  tree-sitter queries: rule examples are fragments (a Java statement
  without a class, a C call without a function), and a regex over masked
  text behaves the same on a fragment and on a whole file. Use the `q`
  kind for structural rules where a regex is fragile.
- R taint rules reuse the engine through `Sink:` fields. A new taint
  kind defaults to the rule id, so only
  [`match.arg()`](https://rdrr.io/r/base/match.arg.html) and the rule’s
  own sanitizers clear it.
  [`as.integer()`](https://rdrr.io/r/base/integer.html),
  [`as.numeric()`](https://rdrr.io/r/base/numeric.html) and
  [`as.double()`](https://rdrr.io/r/base/double.html) keep the taint for
  those kinds but clear the builtin string kinds.
- [`basename()`](https://rdrr.io/r/base/basename.html) clears
  path-traversal taint (RC1004): it removes the directory part, which is
  the defect. A request value passed through
  [`basename()`](https://rdrr.io/r/base/basename.html) into a file call
  is reported by `windows-device-name` (CWE-67) instead, as a Windows
  device name survives it.
- C#, Ruby, Verilog and VHDL grammars are not vendored: each generated
  parser is 15-45 MB and would more than double the source tarball. They
  are read through the comment and string lexer, and their rules are
  regex-based with precision set accordingly.
- Only CWE ids, names and abstraction are shipped, with MITRE’s
  copyright and the terms-of-use grant in `inst/cwe/LICENSE`.

## Before a pull request

``` sh
Rscript dev/tools/gen-rules.R          # after editing a spec
Rscript dev/build-rule-docs.R          # rule pages, coverage ledger, README section
Rscript -e 'testthat::test_local()'
Rscript -e 'lintr::lint_package()'     # 0 lints
Rscript -e 'goodpractice::gp(".")'     # the CI's skip list is in .github/workflows/goodpractice.yaml
R CMD build . && R CMD check --no-manual rkanary_*.tar.gz
Rscript -e 'rkanary::rkanary_main()' scan R tests --min-level error   # the self-scan
```

Every rule needs a bad example that fires and, except whole-repository
rules, a good example that does not; `tests/testthat/test-rules.R` runs
both. A change to the taint engine or a lookup should leave the findings
on real packages identical unless it means to change them; compare a
scan of a few CRAN packages before and after.
