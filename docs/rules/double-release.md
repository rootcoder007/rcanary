# RC5103: Multiple Operations on Resource in Single-Operation Context

- **Rule:** `RC5103`
- **Slug:** `double-release`
- **CWE:** CWE-675, CWE-1341
- **Severity:** warning
- **Precision:** high
- **Languages:** r, c, cpp

## What it reports

same handle released twice on one CFG path: double
fclose/close/free/delete/pthread_mutex_unlock/R_Free; R close(con)
both explicitly and via on.exit(close(con)), dbDisconnect twice,
unlink then file.remove of same path in a cleanup that assumes single
action Checked here: r, c, cpp.

## Reported

```
f <- function(p) { con <- file(p); on.exit(close(con)); x <- readLines(con); close(con); x }
```

## Not reported

```
f <- function(p) { con <- file(p); on.exit(close(con)); readLines(con) }
```

## Suppress it

Put `rcanary: ignore RC5103` in a comment on the line, or on the line above.

