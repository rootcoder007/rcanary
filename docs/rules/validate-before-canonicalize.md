# RC4166: Incorrect Behavior Order

- **Rule:** `RC4166`
- **Slug:** `validate-before-canonicalize`
- **CWE:** CWE-696
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, python

## What it reports

validation before canonicalisation on the same variable: prefix/regex
check (startsWith, grepl, strncmp) on a path or URL that is later
passed to normalizePath/realpath/URLdecode/path.resolve; privilege
drop order setuid before setgid (CWE-648); check before
decode/unescape Checked here: r, python.

## Reported

```
stopifnot(startsWith(p, base)); p <- normalizePath(p)
```

## Not reported

```
p <- normalizePath(p); stopifnot(startsWith(p, base))
```

## Suppress it

Put `rkanary: ignore RC4166` in a comment on the line, or on the line above.

