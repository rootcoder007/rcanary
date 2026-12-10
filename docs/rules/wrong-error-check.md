# RC4611: Incorrect Check of Function Return Value

- **Rule:** `RC4611`
- **Slug:** `wrong-error-check`
- **CWE:** CWE-253
- **Severity:** warning
- **Precision:** high
- **Languages:** c, cpp, r

## What it reports

C: mmap(...) == NULL (should be MAP_FAILED), fopen/malloc/... compared
< 0 or == -1, read/write compared == NULL. R: is.null() wrapped around
calls that never return NULL (file.copy, dir.create, system,
file.exists, grepl). Checked here: c, cpp, r.

## Reported

```
if (mmap(0, n, PROT_READ, MAP_PRIVATE, fd, 0) == NULL) return -1;
```

## Not reported

```
if ((p = mmap(0, n, PROT_READ, MAP_PRIVATE, fd, 0)) == MAP_FAILED) return -1;
```

## Suppress it

Put `rcanary: ignore RC4611` in a comment on the line, or on the line above.

