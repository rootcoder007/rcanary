# RC5041: Cleartext Storage of Sensitive Information in Memory

- **Rule:** `RC5041`
- **Slug:** `secret-not-wiped`
- **CWE:** CWE-316
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

C lexer: free(x) where x matches the secret regex and the same function
has no
explicit_bzero/memset_s/OPENSSL_cleanse/sodium_memzero/SecureZeroMemory
on x before it. R side is review (R cannot wipe memory). Checked here:
c, cpp.

## Reported

```
free(key);
```

## Not reported

```
OPENSSL_cleanse(key, keylen); free(key);
```

## Suppress it

Put `rkanary: ignore RC5041` in a comment on the line, or on the line above.

