# RC4087: Unrestricted Externally Accessible Lock

- **Rule:** `RC4087`
- **Slug:** `shared-lock-file`
- **CWE:** CWE-412
- **Severity:** note
- **Precision:** medium
- **Languages:** r, python, c, cpp

## What it reports

Externally controllable lock: R filelock::lock()/file.create() lock
path literal or file.path() under /tmp or /var/tmp; C
open(O_CREAT|O_EXCL)/flock/lockf on a literal "/tmp/" path; Python
fcntl.flock/filelock.FileLock("/tmp/..."); shell flock /tmp/x.lock
Checked here: r, python, c, cpp.

## Reported

```
lk <- filelock::lock("/tmp/mypkg.lock")
```

## Not reported

```
lk <- filelock::lock(file.path(tools::R_user_dir("mypkg", "cache"), "mypkg.lock"))
```

## Suppress it

Put `rcanary: ignore RC4087` in a comment on the line, or on the line above.

