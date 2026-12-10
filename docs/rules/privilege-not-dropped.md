# RC5033: Least Privilege Violation

- **Rule:** `RC5033`
- **Slug:** `privilege-not-dropped`
- **CWE:** CWE-272
- **Severity:** warning
- **Precision:** low
- **Languages:** c, cpp

## What it reports

C lexer: function calls chroot(), bind() on a literal port < 1024, or
other root-only call, and the file has no subsequent
setuid/setgid/setresuid call. Checked here: c, cpp.

## Reported

```
chroot(dir); chdir("/"); serve();
```

## Not reported

```
chroot(dir); chdir("/"); if (setgid(gid) || setuid(uid)) abort(); serve();
```

## Suppress it

Put `rcanary: ignore RC5033` in a comment on the line, or on the line above.

