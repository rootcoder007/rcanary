# RC4622: Improper Resource Shutdown or Release

- **Rule:** `RC4622`
- **Slug:** `unclosed-resource`
- **CWE:** CWE-404
- **Severity:** note
- **Precision:** medium
- **Languages:** r, c, cpp

## What it reports

R:
file()/url()/gzfile()/bzfile()/xzfile()/socketConnection()/pipe()/DBI::dbConnect()
result assigned to a local in a function with no
close()/dbDisconnect() on that symbol (direct or via on.exit) and not
returned/stored; C: fopen/opendir/popen without fclose/closedir/pclose
in the same function and not returned Checked here: r, c, cpp.

## Reported

```
f <- function(p) { con <- file(p, "r"); readLines(con) }
```

## Not reported

```
f <- function(p) { con <- file(p, "r"); on.exit(close(con)); readLines(con) }
```

## Suppress it

Put `rkanary: ignore RC4622` in a comment on the line, or on the line above.

