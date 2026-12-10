# RC4619: Creation of Temporary File With Insecure Permissions

- **Rule:** `RC4619`
- **Slug:** `temp-file-permissive-mode`
- **CWE:** CWE-378
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, c, cpp

## What it reports

R: Sys.umask("000"/"0") or Sys.chmod(x, mode) with group/other write
(e.g. "0666","0664","0777") where x derives from tempfile(); C:
umask(0), or open()/creat() with O_CREAT and literal mode granting
other-write (0666/0777) on a temp path, or mkstemp() result followed
by fchmod/chmod with other-write Checked here: r, c, cpp.

## Reported

```
f <- tempfile(); writeLines(tok, f); Sys.chmod(f, "0666")
```

## Not reported

```
f <- tempfile(); writeLines(tok, f); Sys.chmod(f, "0600")
```

## Suppress it

Put `rcanary: ignore RC4619` in a comment on the line, or on the line above.

