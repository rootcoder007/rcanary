# RC4164: Permission Race Condition During Resource Copy

- **Rule:** `RC4164`
- **Slug:** `copy-then-chmod`
- **CWE:** CWE-689
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, python, bash

## What it reports

copy then tighten: R file.copy(src, dst) followed by Sys.chmod(dst,
restrictive mode); C open/creat of the destination with 0644/0666 then
fchmod/chmod; Python shutil.copy/copyfile then os.chmod; Shell cp then
chmod 600 Checked here: r, python, bash.

## Reported

```
file.copy(key, dst); Sys.chmod(dst, "0600")
```

## Not reported

```
old <- Sys.umask("077"); on.exit(Sys.umask(old)); file.copy(key, dst)
```

## Suppress it

Put `rkanary: ignore RC4164` in a comment on the line, or on the line above.

