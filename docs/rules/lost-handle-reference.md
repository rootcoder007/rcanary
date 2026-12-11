# RC5122: Missing Reference to Active File Descriptor or Handle

- **Rule:** `RC5122`
- **Slug:** `lost-handle-reference`
- **CWE:** CWE-773
- **Severity:** warning
- **Precision:** high
- **Languages:** c, cpp

## What it reports

handle variable from open/fopen/socket/dup/opendir (C) or
file()/url()/socketConnection() (R) reassigned or goes out of scope
before close on some path; return value of open()/fopen() discarded
Checked here: c, cpp.

## Reported

```
fd = open(a, O_RDONLY); fd = open(b, O_RDONLY);
```

## Not reported

```
fd = open(a, O_RDONLY); close(fd); fd = open(b, O_RDONLY);
```

## Suppress it

Put `rkanary: ignore RC5122` in a comment on the line, or on the line above.

