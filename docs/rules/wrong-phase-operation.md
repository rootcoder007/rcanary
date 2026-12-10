# RC5099: Operation on Resource in Wrong Phase of Lifetime

- **Rule:** `RC5099`
- **Slug:** `wrong-phase-operation`
- **CWE:** CWE-666
- **Severity:** error
- **Precision:** medium
- **Languages:** r

## What it reports

aggregate of use-after-release (CWE-672), double-release (CWE-675),
improper-initialization (CWE-665); plus R connection or DBI handle
used before open / after close (readLines(con) after close(con),
dbGetQuery after dbDisconnect), C FILE* used after fclose Checked
here: r.

## Reported

```
close(con); readLines(con)
```

## Not reported

```
lines <- readLines(con); close(con)
```

## Suppress it

Put `rcanary: ignore RC5099` in a comment on the line, or on the line above.

