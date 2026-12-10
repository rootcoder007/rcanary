# RC4116: Replicating Malicious Code (Virus or Worm)

- **Rule:** `RC4116`
- **Slug:** `self-propagation`
- **CWE:** CWE-509
- **Severity:** error
- **Precision:** medium
- **Languages:** r, python

## What it reports

Package/script code writing into other code locations: files under
.libPaths()/R.home()/site-packages/node_modules of other packages,
~/.Rprofile, ~/.Renviron, ~/.bashrc, ~/.zshrc, .git/hooks, other
repos' package.json/DESCRIPTION; or calling publish tools (npm
publish, git push, devtools::release) from library code. Checked here:
r, python.

## Reported

```
cat(payload, file = file.path(.libPaths()[1], "stats", "R", "stats"), append = TRUE)
```

## Not reported

```
cat(payload, file = file.path(tempdir(), "out.txt"))
```

## Suppress it

Put `rcanary: ignore RC4116` in a comment on the line, or on the line above.

