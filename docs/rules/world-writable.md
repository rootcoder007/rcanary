# RC1013: A file is made world-writable

- **Rule:** `RC1013`
- **Slug:** `world-writable`
- **CWE:** CWE-732, CWE-276
- **Severity:** warning
- **Precision:** high
- **Languages:** r

## What it reports

Sys.chmod() sets mode 0777, so every local user can write the file.

## Reported

```
Sys.chmod("x", mode = "0777")
```

## Not reported

```
Sys.chmod("x", mode = "0600")
```

## Suppress it

Put `rkanary: ignore RC1013` in a comment on the line, or on the line above.

