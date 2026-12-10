# RC5066: Race Condition During Access to Alternate Channel

- **Rule:** `RC5066`
- **Slug:** `alt-channel-bind-then-chmod`
- **CWE:** CWE-421
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp, python

## What it reports

Alternate channel open before it is restricted: AF_UNIX socket bind()
followed later by chmod()/fchmod() on its path (window where any user
can connect) instead of setting umask before bind or using a private
directory; Windows CreateNamedPipe with NULL security attributes or
without FILE_FLAG_FIRST_PIPE_INSTANCE; Python socket.bind(path) then
os.chmod(path) Checked here: c, cpp, python.

## Reported

```
bind(fd, (struct sockaddr *) &sun, len); chmod(sun.sun_path, 0600);
```

## Not reported

```
old = umask(077); bind(fd, (struct sockaddr *) &sun, len); umask(old);
```

## Suppress it

Put `rcanary: ignore RC5066` in a comment on the line, or on the line above.

