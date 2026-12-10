# RC5050: Race Condition Enabling Link Following

- **Rule:** `RC5050`
- **Slug:** `symlink-race-open`
- **CWE:** CWE-363
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

C: lstat()/stat()/access() on a path expression followed in the same
function by open()/fopen()/creat() on the same identifier, where
open() flags lack O_NOFOLLOW and the file is not opened first then
fstat()'d Checked here: c, cpp.

## Reported

```
if (lstat(p, &st) == 0 && !S_ISLNK(st.st_mode)) fd = open(p, O_WRONLY);
```

## Not reported

```
fd = open(p, O_WRONLY | O_NOFOLLOW); fstat(fd, &st);
```

## Suppress it

Put `rcanary: ignore RC5050` in a comment on the line, or on the line above.

