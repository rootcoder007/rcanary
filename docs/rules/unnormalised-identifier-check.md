# RC4246: Improper Validation of Unsafe Equivalence in Input

- **Rule:** `RC4246`
- **Slug:** `unnormalised-identifier-check`
- **CWE:** CWE-1289
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, python

## What it reports

Taint: untrusted identifier compared to an allow/deny literal or path
prefix (==, %in%, startsWith, grepl("^/root"), in) without prior
normalisation (tolower, normalizePath, path_real, os.path.realpath,
Unicode NFC, URLdecode). Checked here: r, python.

## Reported

```
if (startsWith(p, "/srv/data")) readLines(p)
```

## Not reported

```
p <- normalizePath(p); if (startsWith(p, "/srv/data/")) readLines(p)
```

## Suppress it

Put `rkanary: ignore RC4246` in a comment on the line, or on the line above.

