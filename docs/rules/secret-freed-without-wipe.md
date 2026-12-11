# RC5168: Remanent Data Readable after Memory Erase

- **Rule:** `RC5168`
- **Slug:** `secret-freed-without-wipe`
- **CWE:** CWE-1330
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

Secret-named buffers (key|secret|pass|seed|priv) released via
free/R_Free/delete/munmap or going out of scope without a preceding
explicit_bzero/memset_s/sodium_memzero/OPENSSL_cleanse. Checked here:
c, cpp.

## Reported

```
free(key);
```

## Not reported

```
explicit_bzero(key, keylen); free(key);
```

## Suppress it

Put `rkanary: ignore RC5168` in a comment on the line, or on the line above.

