# RC5173: Processor Optimization Removal or Modification of Security-critical Code

- **Rule:** `RC5173`
- **Slug:** `dead-store-zeroization`
- **CWE:** CWE-1037
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

memset/bzero/memcpy-to-zero on a local or soon-freed buffer that is the
buffer's last use before return/free (dead store the compiler may
remove); also secret compare via memcmp/strcmp. Require
explicit_bzero/memset_s/SecureZeroMemory/OPENSSL_cleanse/R_ExplicitZero-volatile
loop and CRYPTO_memcmp. Checked here: c, cpp.

## Reported

```
char key[32]; ... memset(key, 0, sizeof key); return;
```

## Not reported

```
char key[32]; ... explicit_bzero(key, sizeof key); return;
```

## Suppress it

Put `rkanary: ignore RC5173` in a comment on the line, or on the line above.

