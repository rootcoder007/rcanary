# rcanary: semantic code analysis for R

\`rcanary\` parses R source into a positioned tree, tracks taint from
untrusted inputs to dangerous sinks, and reports the result as SARIF,
GitLab SAST or plain text. It has no runtime dependencies beyond base R,
so it can run in any CI job that already has R.

## Details

The entry points are
[`rcanary_scan`](https://rootcoder007.github.io/rcanary/reference/rcanary_scan.md)
for a directory or file,
[`rcanary_rules`](https://rootcoder007.github.io/rcanary/reference/rcanary_rules.md)
for the catalogue, and
[`rcanary_sarif`](https://rootcoder007.github.io/rcanary/reference/rcanary_sarif.md)
for the report GitHub code scanning reads.

## See also

Useful links:

- <https://github.com/rootcoder007/rcanary>

- <https://rootcoder007.github.io/rcanary/>

- Report bugs at <https://github.com/rootcoder007/rcanary/issues>

## Author

**Maintainer**: Vansh Singh Ruhela <vsruhela@proton.me>

Authors:

- Vansh Singh Ruhela <vsruhela@proton.me>

Other contributors:

- Max Brunsfeld (tree-sitter runtime and grammars in src/ts)
  \[contributor, copyright holder\]

- tree-sitter grammar authors (grammars in src/ts; see inst/COPYRIGHTS)
  \[contributor, copyright holder\]

- Unicode, Inc. (ICU macros in src/ts/lib/src/unicode) \[copyright
  holder\]
