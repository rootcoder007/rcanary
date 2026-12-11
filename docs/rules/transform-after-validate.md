# RC4034: Incorrect Behavior Order: Early Validation

- **Rule:** `RC4034`
- **Slug:** `transform-after-validate`
- **CWE:** CWE-179, CWE-181
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, python

## What it reports

CFG order: a guard (if/stopifnot/validate/assert) on variable X, then X
reassigned by a transform
(gsub/sub/URLdecode/tolower/normalizePath/stri_trans_*/unquote/replace)
before X reaches a taint sink; the check validated the pre-transform
value Checked here: r, python.

## Reported

```
stopifnot(grepl("^[a-z]+$", x)); x <- URLdecode(x); system2("tool", x)
```

## Not reported

```
x <- URLdecode(x); stopifnot(grepl("^[a-z]+$", x)); system2("tool", x)
```

## Suppress it

Put `rkanary: ignore RC4034` in a comment on the line, or on the line above.

