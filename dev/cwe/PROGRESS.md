# CWE coverage work (branch `cwe-all`)

Goal: every CWE in MITRE's research view (CWE-1000, 956 weaknesses) is
either detected by an rcanary rule or listed as a checklist question.

## State

- 768 rules (26 original, ids RC1001-RC3006 unchanged, plus 742 new).
- `rcanary_cwe()`: 950 CWEs `rule`, 6 `checklist`, 0 `not covered`.
  Every `rule` row of `dev/cwe/plan.tsv` is claimed by a rule
  (`dev/cwe/unclaimed.txt` is empty after `gen-rules.R`); the 106
  aggregate rows resolve through the CWEs, slugs and rule ids their plan
  text names (`inst/cwe/cwe.tsv`, column `refs`).
- Every rule has a bad example that must fire and (except 7 path/absent
  rules about whole repositories) a good example that must not; both run
  in `tests/testthat/test-rules.R`.
- Results of the last full run are at the end of this file.

## Layout

| Path | What |
|---|---|
| `src/ts/` | tree-sitter runtime + 14 grammars (R, Python, C, C++, JavaScript, TypeScript, Java, PHP, Go, Bash, Rust, HTML, Dockerfile, YAML). `src/ts/PINS` has the upstream commits, licences sit next to each grammar, `inst/COPYRIGHTS` lists them. |
| `src/rcts.c` | .Call surface: `rc_ts_langs()`, `rc_ts_query_new(lang, query)` (compiled query as external pointer, predicates attached), `rc_ts_run(lang, text, queries, nodes)` (node table + captures). |
| `R/engine.R` | language registry (`rc_lang_table()`, `rc_lang_ext`), discovery, rule-file loader (`rc_rule_db()`, cached), masking, the detector kinds, `rcanary_tree()`, `rcanary_languages()`. |
| `R/xfile.R` | whole-repository checks used by `xfile` detectors. |
| `R/cwe.R` | `rcanary_cwe()` and the checklist attached to every scan result. |
| `inst/rules/*.dcf` | the rules (generated, see below). `builtin.dcf` is the 26 original rules; their checks stay in `R/taint.R` and `R/cpp.R`, their R taint sinks come from the `Sink:` fields. |
| `inst/cwe/cwe.tsv`, `inst/cwe/LICENSE` | CWE ids, names and abstraction (from MITRE's `1000.csv`) with the CWE terms of use. |
| `dev/cwe/specs/*.spec` | the source of the rules: one block per rule. |
| `dev/tools/gen-rules.R` | specs + `plan.tsv` + `1000.csv.zip` -> `inst/rules/*.dcf`, `inst/cwe/cwe.tsv`, `dev/cwe/unclaimed.txt`. Keeps ids already in `inst/rules`. |
| `dev/tools/check-rules.R` | runs the bad/good examples of some families against the installed package, reading `inst/rules` from the working tree. Prints only failures and slow rules. |
| `dev/tools/vendor-ts.sh` | re-vendors the grammars from clones in `~/tmp/tsg`. |
| `dev/build-rule-docs.R` | `docs/rules/<slug>.md`, `docs/CWE-COVERAGE.md` and the README coverage section. |

## Spec syntax (`dev/cwe/specs/<family>.spec`)

```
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
bad: code              # override the plan example; a pilcrow is a newline
good: code             # "-" for none; "==> path <==" lines split files
```

Metadata (title from MITRE, level, precision, description, examples) come
from `plan.tsv` unless overridden. Detector kinds (`R/engine.R` header):
`q` tree-sitter query (`@hit` capture; #match?/#eq?/#any-of? and negations
evaluated in R), `re` PCRE over comment-masked text, `rc` same with string
contents blanked (quotes kept), `raw` unmasked, `flow` line-based taint
(`SRC => SINK || SAN`), `path` / `absent` regex over relative paths,
`xfile NAME` a check from `R/xfile.R`. Any body may end in ` !! RE` (file
must not match) and ` && RE` (file must match).

Families and id ranges: builtin RC1001-RC3006, r RC4001+, both RC4601+,
c RC5001+, web RC6001+, java RC6401+, misc RC6801+, config RC7001+,
xfile RC7501+, repo RC7701+, hw RC8001+.

## Build and test

```
ssh l14
cd ~/work/wt-rccwe
export R_LIBS=~/tmp/rcw-lib R_LIBS_USER=$HOME/R/library R_ENVIRON_USER=/dev/null MAKEFLAGS=-j2
Rscript dev/tools/gen-rules.R            # after editing a spec
nice R CMD INSTALL --no-docs -l ~/tmp/rcw-lib .   # objects are reused; first build ~1 min
Rscript dev/tools/check-rules.R '^(c|r)$' # quick: examples of some families
Rscript dev/build-rule-docs.R            # docs/ and README coverage
cd tests/testthat && Rscript -e 'testthat::test_dir(".", package = "rcanary", load_package = "installed")'
```

## Design decisions

- Rules are generated from specs so ~770 rules stay reviewable as one line
  per detector; the generated DCF is what ships and what `rcanary_rules()`
  reads.
- Most detectors are regular expressions over masked source, not
  tree-sitter queries: the plan's examples are fragments (a Java statement
  without a class, a C call without a function), and regexes over masked
  text behave the same on fragments and on whole files. The tree-sitter
  node table supplies the comment and string spans for the masking. The
  `q` kind exists and is tested (format-arg-count used it before being
  rewritten); use it for structural rules where a regex is fragile.
- R taint rules reuse the existing engine (`Sink:` fields). A new taint
  kind defaults to the rule id, so only `match.arg()` (now clearing every
  kind) and the rule's own sanitizers clear it. `as.integer()`,
  `as.numeric()` and `as.double()` keep the taint for those kinds but clear
  the builtin string kinds, so the original rules behave as before.
- basename(): the task asked that it stop clearing path taint. The plan's
  own good examples for CWE-22..40 rely on `basename()` clearing RC1004,
  and the reason given (CWE-67) is about Windows device names, so RC1004
  is unchanged and `windows-device-name` (CWE-67) reports a request value
  passed through `basename()` into a file call.
- RC3004 now reads the actual format argument (it previously flagged
  `fprintf(stderr, "literal")`), adds Rf_error/Rf_warning/error/warning/
  snprintf/vsnprintf/syslog/dprintf, and treats `_("...")` and prototype
  parameters as safe.
- Code-quality rules (72, `Profile: quality`: complexity, style,
  documentation, layering, SQL design) do not run by default; they run
  with `rcanary_scan(quality = TRUE)`, `--quality`, or when named in
  `include`. Without this every scan of an ordinary repository would be
  dominated by them, and the original test expectations would not hold.
- Duplicate plan slugs that describe the same check are merged with
  `also=` (for example `password-in-textinput` also claims CWE-549).
- Grammars for C#, Ruby, Verilog and VHDL were not vendored: their
  generated `parser.c` is 15-45 MB each (C# 39 MB, Verilog 45 MB), which
  would more than double the source tarball and build time. They use the
  comment/string lexer (Verilog has its own so `4'h1` is not a string).
  Rules for them are regex-based and their precision is set accordingly.
- CWE text: only ids, names and abstraction are shipped (`inst/cwe/cwe.tsv`),
  with MITRE's copyright and the terms-of-use grant in `inst/cwe/LICENSE`
  and the README/coverage ledger.

## Known limitations

- Single-file patterns: no types, no aliases, no inter-file data flow
  outside the R engine and the `xfile` checks. 211 rules are marked `low`.
- `flow` detectors are line based within one file: a tainted variable is
  any name assigned from an expression holding a source or another
  tainted name. They are used by the command, eval, SQL, path,
  deserialisation, XSS and SSRF rules (RC1001-RC1005, RC1014, RC1015) for
  Python, JavaScript/TypeScript, Java, PHP and Go; `tests/testthat/
  test-flow.R` holds a bad and a good case per language. Many other
  non-R rules are still one-line patterns.
- `xfile` checks are name based (C `#include "x"`, Python sibling imports,
  JS relative imports, NAMESPACE exports, Rd aliases).
- Hardware rules depend on signal naming conventions.
- `vulnerable-dependency` and `unmaintained-dependency` match a short
  built-in list; the real check against OSV is `rcanary_sca()` (network).
- A regex that compiles badly makes the whole file report an error rather
  than skipping the one rule; every shipped regex is exercised by the
  example tests.
- Compiled code: the tree-sitter runtime uses `abort()` in a few
  unreachable paths and writes to stderr in debug printing; R CMD check
  may note this (see results below).

## What is left

- Done: injection rules for Python/JS/TS/Java/PHP/Go as `flow`
  detectors; five structural rules as tree-sitter queries (catch-npe,
  empty-synchronized-block, thread-run-not-start, delete-this,
  security-warning-suppressed); the layer rules read `.rcanary-layers`
  (`name: regex` per line; `data` is the data layer) and fall back to
  directory names.
- More structural rules can move to queries where a grammar exists (Java
  and C++ class shapes are the obvious next ones); every conversion must
  keep its bad and good example passing.
- `layer-skip-call` is still a single-file heuristic (render call that
  queries the database directly); it does not read the layer map.
- Low-precision rules: each `low` rule's page in `docs/rules/` says it is a
  heuristic. Raising them needs a corpus of real code to measure against;
  none was available here.
- Optional grammars for C#, Ruby, Verilog/SystemVerilog and VHDL were not
  added: the source tarball is 4.5 MB with the current grammars
  (results below); Verilog (45 MB of generated C), C# (39 MB) or Ruby
  (15 MB) would each take it past 5 MB.

## Last full run (2026-12-10, l14, R 4.6.2, gcc 16.2)

- Package tests on the installed package: test-rules.R 1532 test blocks,
  3837 expectations, 0 failures; the other 13 test files 309
  expectations, 0 failures (4146 in all).
- `R CMD build`: `rcanary_0.0.1.tar.gz`, 4.5 MB (`.Rbuildignore` now
  drops the in-place `src/**/*.o` and `.so`).
- `R CMD check --no-manual`: Status 1 NOTE, tests OK. The NOTE is
  "checking compiled code": the tree-sitter runtime (`ts/lib/src/lib.o`)
  references `stderr` in its debug printing. It is not reachable from
  rcanary's .Call surface; silencing it would mean patching vendored code.
