# CWE coverage work (branch cwe-all)

Status: in progress. See the sections below; they are updated with every commit.

## Engine

- `src/ts/`: tree-sitter runtime and grammars, vendored by
  `dev/tools/vendor-ts.sh` from clones in `~/tmp/tsg` (pins in `src/ts/PINS`,
  licences in `inst/COPYRIGHTS`). `src/rcts.c` is the .Call surface:
  `rc_ts_langs()`, `rc_ts_query_new(lang, query)`, `rc_ts_run(lang, text,
  queries, nodes)`.
- `R/engine.R`: language registry, file discovery, rule-file loader, comment
  and string masking, and the detector kinds (q, re, rc, raw, flow, path,
  absent). Header comment of that file documents the detector syntax.
- `inst/rules/builtin.dcf`: the 26 original rules (RC1001-RC3006) as data.
  Their checks stay in `R/taint.R` and `R/cpp.R`; the R taint sinks now come
  from the `Sink:` fields.
