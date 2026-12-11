# RC5083: Use of umask() with chmod-style Argument

- **Rule:** `RC5083`
- **Slug:** `umask-chmod-style`
- **CWE:** CWE-560
- **Severity:** warning
- **Precision:** high
- **Languages:** c, cpp, r, python, bash

## What it reports

umask()/Sys.umask()/os.umask()/umask command whose argument has the
owner read bit set (e.g. 0644, 0755, 0600, "644") i.e. looks like a
permission mode rather than a mask. Checked here: c, cpp, r, python,
bash.

## Reported

```
umask(0644);
```

## Not reported

```
umask(022);
```

## Suppress it

Put `rkanary: ignore RC5083` in a comment on the line, or on the line above.

