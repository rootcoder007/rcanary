# RC5032: Privilege Dropping / Lowering Errors

- **Rule:** `RC5032`
- **Slug:** `privilege-drop-order`
- **CWE:** CWE-271
- **Severity:** error
- **Precision:** high
- **Languages:** c, cpp

## What it reports

aggregate of privilege-not-dropped (272), unchecked-setuid (273), plus
wrong drop order: setuid() before setgid()/setgroups() in the same
function; Dockerfile without a final USER. Checked here: c, cpp.

## Reported

```
setuid(uid); setgid(gid);
```

## Not reported

```
setgroups(0, NULL); setgid(gid); setuid(uid);
```

## Suppress it

Put `rkanary: ignore RC5032` in a comment on the line, or on the line above.

