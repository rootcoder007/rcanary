# RC5053: Context Switching Race Condition

- **Rule:** `RC5053`
- **Slug:** `nonatomic-privilege-switch`
- **CWE:** CWE-368
- **Severity:** error
- **Precision:** high
- **Languages:** c, cpp

## What it reports

Non-atomic or mis-ordered privilege context switches:
setuid()/seteuid() called before
setgid()/setegid()/initgroups()/setgroups() in the same function;
setuid/seteuid/setgid/setresuid return value not checked; temporary
seteuid() drop followed by exec*/system without restoring/permanent
drop; chroot() not followed by chdir("/") Checked here: c, cpp.

## Reported

```
setuid(pw->pw_uid); setgid(pw->pw_gid);
```

## Not reported

```
if (setgroups(0, NULL) || setgid(pw->pw_gid) || setuid(pw->pw_uid)) abort();
```

## Suppress it

Put `rkanary: ignore RC5053` in a comment on the line, or on the line above.

