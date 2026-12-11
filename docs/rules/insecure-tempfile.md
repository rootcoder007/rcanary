# RC1012: A temporary file is created in a shared directory

- **Rule:** `RC1012`
- **Slug:** `insecure-tempfile`
- **CWE:** CWE-377, CWE-379
- **Severity:** warning
- **Precision:** high
- **Languages:** r

## What it reports

tempfile() writes into a shared or attacker-controlled directory; use
the default tempdir() or a directory with restrictive permissions.

## Reported

```
tempfile(tmpdir = "/tmp")
```

## Not reported

```
tempfile()
```

## Suppress it

Put `rkanary: ignore RC1012` in a comment on the line, or on the line above.

