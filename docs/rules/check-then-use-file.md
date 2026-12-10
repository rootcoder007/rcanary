# RC4618: Time-of-check Time-of-use (TOCTOU) Race Condition

- **Rule:** `RC4618`
- **Slug:** `check-then-use-file`
- **CWE:** CWE-367
- **Severity:** note
- **Precision:** medium
- **Languages:** r, c, cpp

## What it reports

R: if (file.exists(p)/dir.exists(p)/!file.exists(p)) followed in the
guarded branch by a write/remove on the same symbol
(writeLines/saveRDS/file.create/dir.create/file.remove/unlink/file.copy
to=p); C: access(p, ...) followed by open/fopen/unlink/rename/chmod on
same identifier Checked here: r, c, cpp.

## Reported

```
if (!file.exists(f)) writeLines(x, f)
```

## Not reported

```
con <- file(f, open = "wx"); writeLines(x, con); close(con)
```

## Suppress it

Put `rcanary: ignore RC4618` in a comment on the line, or on the line above.

