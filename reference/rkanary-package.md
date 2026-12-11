# rkanary: semantic code analysis for R

\`rkanary\` parses R source into a positioned tree, tracks taint from
untrusted inputs to dangerous sinks, and reports the result as SARIF,
GitLab SAST or plain text. It has no runtime dependencies beyond base R,
so it can run in any CI job that already has R.

## Details

The entry points are
[`rkanary_scan`](https://rootcoder007.github.io/rkanary/reference/rkanary_scan.md)
for a directory or file,
[`rkanary_rules`](https://rootcoder007.github.io/rkanary/reference/rkanary_rules.md)
for the catalogue, and
[`rkanary_sarif`](https://rootcoder007.github.io/rkanary/reference/rkanary_sarif.md)
for the report GitHub code scanning reads.

## See also

Useful links:

- <https://github.com/rootcoder007/rkanary>

- <https://rootcoder007.github.io/rkanary/>

- Report bugs at <https://github.com/rootcoder007/rkanary/issues>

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
