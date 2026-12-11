# RC7026: Exposure of Version-Control Repository to an Unauthorized Control Sphere

- **Rule:** `RC7026`
- **Slug:** `vcs-dir-exposed`
- **CWE:** CWE-527
- **Severity:** warning
- **Precision:** medium
- **Languages:** dockerfile, repo

## What it reports

.git/.svn/.hg/.bzr directories or files inside web roots (www/,
inst/www/, public/, static/, docs/ served dirs); Dockerfile COPY .
with no .dockerignore excluding .git; .Rbuildignore / .npmignore /
MANIFEST.in that re-include VCS dirs; nginx/Apache configs without a
deny rule for /\.git. Checked here: dockerfile, repo.

## Reported

```
COPY . /srv/app
```

## Not reported

```
COPY src/ /srv/app/src/
```

## Suppress it

Put `rkanary: ignore RC7026` in a comment on the line, or on the line above.

