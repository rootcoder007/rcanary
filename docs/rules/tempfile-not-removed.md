# RC4099: Incomplete Cleanup

- **Rule:** `RC4099`
- **Slug:** `tempfile-not-removed`
- **CWE:** CWE-459
- **Severity:** note
- **Precision:** medium
- **Languages:** r

## What it reports

R: tempfile()/tempdir() subdirectory created
(writeLines/dir.create/download.file/saveRDS to it) in a function with
no unlink()/file.remove() on that symbol, directly or via on.exit(),
and the path is not returned Checked here: r.

## Reported

```
f <- function(u) { p <- tempfile(); download.file(u, p); read.csv(p) }
```

## Not reported

```
f <- function(u) { p <- tempfile(); on.exit(unlink(p)); download.file(u, p); read.csv(p) }
```

## Suppress it

Put `rcanary: ignore RC4099` in a comment on the line, or on the line above.

