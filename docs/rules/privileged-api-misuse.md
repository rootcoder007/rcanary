# RC5096: Incorrect Use of Privileged APIs

- **Rule:** `RC5096`
- **Slug:** `privileged-api-misuse`
- **CWE:** CWE-648
- **Severity:** error
- **Precision:** high
- **Languages:** c, cpp

## What it reports

setuid/seteuid/setgid/setegid/setresuid/setgroups/initgroups return
value unchecked; setuid() called before setgid()/setgroups() when
dropping privileges; chroot() not followed by chdir("/"); seteuid used
where permanent drop intended Checked here: c, cpp.

## Reported

```
setuid(pw->pw_uid); setgid(pw->pw_gid);
```

## Not reported

```
if (setgroups(0, NULL) || setgid(pw->pw_gid) || setuid(pw->pw_uid)) abort();
```

## Suppress it

Put `rkanary: ignore RC5096` in a comment on the line, or on the line above.

