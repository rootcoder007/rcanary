# RC7712: Reliance on Insufficiently Trustworthy Component

- **Rule:** `RC7712`
- **Slug:** `untrusted-dependency-source`
- **CWE:** CWE-1357
- **Severity:** warning
- **Precision:** medium
- **Languages:** dcf, json

## What it reports

Dependencies from untrusted or unpinned sources: DESCRIPTION Remotes:
unpinned GitHub refs, Additional_repositories over http or personal
hosts, package.json git/http URLs, requirements without hashes, go.mod
replace to forks, Cargo git deps without rev. Checked here: dcf, json.

## Reported

```
Package: demo
Remotes: someuser/pkg
```

## Not reported

```
Package: demo
Remotes: someuser/pkg@a1b2c3d
```

## Suppress it

Put `rkanary: ignore RC7712` in a comment on the line, or on the line above.

