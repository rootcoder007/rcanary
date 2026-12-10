# RC5113: Compiler Optimization Removal or Modification of Security-critical Code

- **Rule:** `RC5113`
- **Slug:** `dead-store-secret-wipe`
- **CWE:** CWE-733
- **Severity:** warning
- **Precision:** high
- **Languages:** c, cpp

## What it reports

memset/bzero/explicit loop zeroing of a buffer holding
key/password/secret material (name heuristic or passed to crypto APIs)
that is followed only by free()/end of scope (dead store the optimiser
may delete); suggest explicit_bzero, memset_s, sodium_memzero,
OPENSSL_cleanse, SecureZeroMemory Checked here: c, cpp.

## Reported

```
memset(key, 0, sizeof key); free(key);
```

## Not reported

```
sodium_memzero(key, sizeof key); free(key);
```

## Suppress it

Put `rcanary: ignore RC5113` in a comment on the line, or on the line above.

