# RC5034: Improper Check for Dropped Privileges

- **Rule:** `RC5034`
- **Slug:** `unchecked-setuid`
- **CWE:** CWE-273
- **Severity:** error
- **Precision:** high
- **Languages:** c, cpp

## What it reports

C call table:
setuid/setgid/seteuid/setegid/setresuid/setresgid/setgroups/initgroups
used as an expression statement (return value discarded). Checked
here: c, cpp.

## Reported

```
setuid(uid);
```

## Not reported

```
if (setuid(uid) != 0) abort();
```

## Suppress it

Put `rkanary: ignore RC5034` in a comment on the line, or on the line above.

