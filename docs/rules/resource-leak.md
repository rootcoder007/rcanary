# RC4174: Missing Release of Resource after Effective Lifetime

- **Rule:** `RC4174`
- **Slug:** `resource-leak`
- **CWE:** CWE-772, CWE-1091
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, c, cpp, python

## What it reports

CFG path from acquire to function exit without release: C
malloc/fopen/open/socket/PROTECT without free/fclose/close/UNPROTECT
(incl. error paths); R
file()/url()/gzfile()/pipe()/socketConnection()/dbConnect() without
close()/dbDisconnect() or on.exit(); Python open() outside with
Checked here: r, c, cpp, python.

## Reported

```
con <- file(p, "r"); x <- readLines(con)
```

## Not reported

```
con <- file(p, "r"); on.exit(close(con)); x <- readLines(con)
```

## Suppress it

Put `rcanary: ignore RC4174` in a comment on the line, or on the line above.

