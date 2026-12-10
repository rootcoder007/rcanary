# RC4610: Unchecked Return Value

- **Rule:** `RC4610`
- **Slug:** `unchecked-return`
- **CWE:** CWE-252
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, c, cpp

## What it reports

C:
setuid/setgid/chdir/chroot/fread/fwrite/read/write/malloc/calloc/getrandom
called as an expression statement (result discarded). R:
file.copy/file.rename/file.remove/dir.create/unlink/Sys.chmod/system(intern=FALSE)
used as a bare statement, not assigned, not in
if()/stopifnot()/isTRUE(). Checked here: r, c, cpp.

## Reported

```
file.copy(src, dst)
```

## Not reported

```
if (!file.copy(src, dst)) stop("copy failed")
```

## Suppress it

Put `rcanary: ignore RC4610` in a comment on the line, or on the line above.

