# RC5150: Insecure Automated Optimizations

- **Rule:** `RC5150`
- **Slug:** `elidable-secret-wipe`
- **CWE:** CWE-1038
- **Severity:** warning
- **Precision:** high
- **Languages:** c, cpp, make

## What it reports

secret wipes the optimiser may delete (memset(buf,0,n) followed by
free/return with no later read) instead of
explicit_bzero/memset_s/OPENSSL_cleanse/sodium_memzero;
-ffast-math/-Ofast/-funsafe-math-optimizations in Makevars/CMake for
security or numeric code Checked here: c, cpp, make.

## Reported

```
memset(key, 0, sizeof key); free(key);
```

## Not reported

```
explicit_bzero(key, sizeof key); free(key);
```

## Suppress it

Put `rcanary: ignore RC5150` in a comment on the line, or on the line above.

