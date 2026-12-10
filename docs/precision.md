# Precision and recall on real code

Measured 2026-12-10. These numbers are the reason to read a finding as a
place to look, not as a proven defect.

## Corpus

60 CRAN packages: the 50 most downloaded, plus shiny, httr, httr2, plumber,
DBI, RSQLite, openssl, xml2, readr and data.table.

A first scan reported 9191 findings. Sampling the noisiest rules showed
patterns that were not defects; fixing them (commit `7c729a2`) brought the
same corpus to 6117.

| Rule | | Before | After |
|---|---|---:|---:|
| RC4134 | unreachable-code | 867 | 157 |
| RC3004 | format-string | 783 | 246 |
| RC4610 | unchecked-return | 441 | 441 |
| RC5079 | assign-in-condition | 428 | 10 |
| RC4627 | obsolete-function | 374 | 20 |
| RC2004 | superassignment | 348 | 348 |
| RC5003 | alloc-size-overflow | 325 | 325 |
| RC4103 | missing-switch-default | 309 | 285 |
| RC4105 | comparison-no-effect | 218 | 2 |
| RC5102 | use-after-release | 211 | 96 |
| RC1007 | weak-hash | 204 | 204 |
| RC3003 | unbounded-sprintf | 184 | 18 |
| RC5099 | wrong-phase-operation | 182 | 4 |
| RC5120 | side-effect-in-short-circuit | 175 | 88 |
| RC4100 | duplicate-list-names | 167 | 159 |
| RC5149 | reference-equality-compare | 146 | 0 |

A second round (`7e01fb7`) removed further shapes in unreachable-code,
format-string, use-after-release and duplicate-list-names; the corpus has not
been rescanned since.

No precision percentage is given: findings were sampled to locate false
patterns, not labelled one by one. Rules that did not move (unchecked-return,
superassignment, weak-hash) report what their title says; whether that
matters depends on the code, for example weak hashes in a hashing library's
own tests.

## Recall against R security advisories

Each advisory in the R Consortium's database with a fixed CRAN release was
checked by scanning the last vulnerable version and the first fixed one, and
looking for a finding that points at the flaw and disappears with the fix.

| Advisory | Package | Flaw | Reported |
|---|---|---|---|
| RSEC-2023-0 | readxl 1.0.0 | memory writes out of bounds in bundled libxls | no |
| RSEC-2023-1 | readxl 1.2.0 | double free in bundled libxls | no |
| RSEC-2023-2 | readxl 1.4.1 | denial of service in libxls `xls_getWorkSheet` | no |
| RSEC-2023-3 | jsonlite 1.8.7 | memory leak in bundled yajl | no |
| RSEC-2023-4 | igraph 1.2.1 | NULL dereference in `igraph_i_strdiff` | no |
| RSEC-2023-5 | haven 1.1.0 | loop, leak and over-read in bundled ReadStat | no |
| RSEC-2023-6 | commonmark 1.7 | denial of service in bundled cmark | no |
| RSEC-2023-7 | commonmark 1.7 | denial of service and code execution in cmark | no |
| RSEC-2023-8 | commonmark 1.9.1 | denial of service in cmark | no |
| RSEC-2023-9 | gdata 2.19.0 | `eval` of file content in a bundled Perl module | no |
| RSEC-2025-0 | gh 1.4.1 | tokens written to the response cache | no |
| RSEC-2025-1 | plotly 4.11.0 | prototype pollution in bundled JavaScript | no |
| RSEC-2026-1 | png 0.1-8 | vulnerable library fetched at build on old Windows | no |

**0 of 13.** Several vulnerable versions have warnings in the same file, for
example memory-handling findings across libxls and ReadStat that disappear
when the library is updated, but none could be tied to the advisory's flaw.

These are flaws that need path-sensitive memory analysis, knowledge of a
library's semantics, or a dependency database. rcanary is built for the
mistakes a package author writes: input reaching `system()`, `eval()`, SQL or
a file path. For known-vulnerable versions use `rcanary_sca()`, which asks
OSV.
