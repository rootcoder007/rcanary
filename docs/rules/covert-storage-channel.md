# RC4121: Covert Storage Channel

- **Rule:** `RC4121`
- **Slug:** `covert-storage-channel`
- **CWE:** CWE-515
- **Severity:** note
- **Precision:** low
- **Languages:** r, python

## What it reports

Writes of variable data into metadata channels:
Sys.setFileTime()/os.utime/utime() with times derived from data,
Sys.chmod()/chmod with data-derived modes, file names built from
secret-named variables, environment variables of child processes set
from secrets. Checked here: r, python.

## Reported

```
Sys.setFileTime(f, as.POSIXct(secret_num, origin = "1970-01-01"))
```

## Not reported

```
Sys.setFileTime(f, Sys.time())
```

## Suppress it

Put `rcanary: ignore RC4121` in a comment on the line, or on the line above.

