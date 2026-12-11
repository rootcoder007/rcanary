# RC4242: Application-Level Admin Tool with Inconsistent View of Underlying Operating System

- **Rule:** `RC4242`
- **Slug:** `direct-os-db-parse`
- **CWE:** CWE-1249
- **Severity:** note
- **Precision:** medium
- **Languages:** r, python, c, cpp, bash

## What it reports

admin code parsing OS databases directly instead of OS APIs: reading
/etc/passwd, /etc/group, /etc/shadow, /etc/hosts, /proc for
user/process enumeration (readLines("/etc/passwd"),
open('/etc/passwd'), fopen("/etc/passwd")) rather than
getpwent/getent/NSS/psutil Checked here: r, python, c, cpp, bash.

## Reported

```
users <- readLines("/etc/passwd")
```

## Not reported

```
users <- system2("getent", "passwd", stdout = TRUE)
```

## Suppress it

Put `rkanary: ignore RC4242` in a comment on the line, or on the line above.

