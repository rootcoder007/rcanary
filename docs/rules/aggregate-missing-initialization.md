# RC5145: Missing Initialization of Resource

- **Rule:** `RC5145`
- **Slug:** `aggregate-missing-initialization`
- **CWE:** CWE-909
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

aggregate of uninitialized-read (CWE-908), uninit-pointer (CWE-824),
plus uninitialised stack struct or malloc buffer passed to
write/send/fwrite/memcpy-out (padding/info leak) Checked here: c, cpp.

## Reported

```
struct msg m; m.len = n; send(fd, &m, sizeof m, 0);
```

## Not reported

```
struct msg m = {0}; m.len = n; send(fd, &m, sizeof m, 0);
```

## Suppress it

Put `rcanary: ignore RC5145` in a comment on the line, or on the line above.

