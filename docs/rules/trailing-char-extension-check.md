# RC4024: Improper Neutralization of Trailing Special Elements

- **Rule:** `RC4024`
- **Slug:** `trailing-char-extension-check`
- **CWE:** CWE-162
- **Severity:** warning
- **Precision:** low
- **Languages:** r, python

## What it reports

Extension/suffix allowlist or denylist check on tainted filenames
(endsWith, tools::file_ext, grepl("\\.ext$"), str.endswith, pathinfo)
followed by a write/serve of the same value without
trimws()/normalizePath()/removal of trailing dots and spaces (Windows
strips them: shell.php. -> shell.php) Checked here: r, python.

## Reported

```
if (!endsWith(f, ".exe")) file.copy(tmp, file.path(dir, f))
```

## Not reported

```
f <- trimws(f); if (!endsWith(tolower(f), ".exe")) file.copy(tmp, file.path(dir, f))
```

## Suppress it

Put `rcanary: ignore RC4024` in a comment on the line, or on the line above.

