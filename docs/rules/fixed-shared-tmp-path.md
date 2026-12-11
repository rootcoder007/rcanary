# RC4602: Improper Link Resolution Before File Access

- **Rule:** `RC4602`
- **Slug:** `fixed-shared-tmp-path`
- **CWE:** CWE-59, CWE-61, CWE-62, CWE-65
- **Severity:** warning
- **Precision:** high
- **Languages:** r, c, cpp

## What it reports

R: write/create sinks (writeLines, cat(file=), saveRDS, file(open='w'),
file.copy to, download.file destfile) with a literal path under /tmp,
/var/tmp, /dev/shm or C:/Windows/Temp; C: open()/fopen() for writing
on a literal shared-dir path or without O_NOFOLLOW|O_EXCL, and
access()/stat()/lstat() then open() on the same name (TOCTOU) Checked
here: r, c, cpp.

## Reported

```
writeLines(x, '/tmp/model.txt')
```

## Not reported

```
writeLines(x, tempfile(fileext = '.txt'))
```

## Suppress it

Put `rkanary: ignore RC4602` in a comment on the line, or on the line above.

