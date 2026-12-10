# RC5029: Improper Clearing of Heap Memory Before Release

- **Rule:** `RC5029`
- **Slug:** `realloc-secret-buffer`
- **CWE:** CWE-244
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

C call table: realloc( whose first argument identifier matches the
secret-name regex used by RC1006 (key|secret|password|token|passwd).
Checked here: c, cpp.

## Reported

```
key = realloc(key, n * 2);
```

## Not reported

```
nk = malloc(n * 2); memcpy(nk, key, n); explicit_bzero(key, n); free(key); key = nk;
```

## Suppress it

Put `rcanary: ignore RC5029` in a comment on the line, or on the line above.

