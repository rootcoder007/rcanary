# RC4152: Improper Restriction of Names for Files and Other Resources

- **Rule:** `RC4152`
- **Slug:** `tainted-file-name`
- **CWE:** CWE-641
- **Severity:** warning
- **Precision:** medium
- **Languages:** r

## What it reports

taint: untrusted source -> file/resource name in a create/write call
(file.create, writeLines/file(), saveRDS, dir.create,
fopen/open/creat, open()) without basename() plus allowlist regex;
flags reserved names (CON, NUL, AUX, COM1), leading dot, path
separators, overlong names; RC1004 covers traversal only Checked here:
r.

## Reported

```
writeLines(x, file.path(dir, input$name))
```

## Not reported

```
writeLines(x, file.path(dir, paste0(openssl::rand_bytes(8), ".txt")))
```

## Suppress it

Put `rcanary: ignore RC4152` in a comment on the line, or on the line above.

