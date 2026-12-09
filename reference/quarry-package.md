# quarry: semantic code analysis for R

\`quarry\` parses R source into a positioned tree, tracks taint from
untrusted inputs to dangerous sinks, and reports the result as SARIF,
GitLab SAST or plain text. It has no runtime dependencies beyond base R,
so it can run in any CI job that already has R.

## Details

The entry points are
[`quarry_scan`](https://rootcoder007.github.io/quarry/reference/quarry_scan.md)
for a directory or file,
[`quarry_rules`](https://rootcoder007.github.io/quarry/reference/quarry_rules.md)
for the catalogue, and
[`quarry_sarif`](https://rootcoder007.github.io/quarry/reference/quarry_sarif.md)
for the report GitHub code scanning reads.

## See also

Useful links:

- <https://github.com/rootcoder007/quarry>

- Report bugs at <https://github.com/rootcoder007/quarry/issues>

## Author

**Maintainer**: Vansh Singh Ruhela <vsruhela@proton.me>
