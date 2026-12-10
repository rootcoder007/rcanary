# RC7022: Behavioral Change in New Version or Environment

- **Rule:** `RC7022`
- **Slug:** `unpinned-dependency`
- **CWE:** CWE-439
- **Severity:** note
- **Precision:** high
- **Languages:** yaml, json, text, dockerfile

## What it reports

Behaviour drift from unpinned dependencies/environments: package.json
versions "*", "latest", ">=" without upper bound and no lockfile
committed; requirements without == pins and no lock/constraints file;
DESCRIPTION Imports/LinkingTo for packages with known breaking API
history without (>= x) floor; Dockerfile FROM image:latest or no
tag/digest; GitHub Actions uses: owner/action@main|master|branch (not
a SHA or tag); R remotes::install_github without ref Checked here:
yaml, json, text, dockerfile.

## Reported

```
uses: actions/checkout@main
```

## Not reported

```
uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11
```

## Suppress it

Put `rcanary: ignore RC7022` in a comment on the line, or on the line above.

