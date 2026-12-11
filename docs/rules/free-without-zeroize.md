# RC5023: Sensitive Information in Resource Not Removed Before Reuse

- **Rule:** `RC5023`
- **Slug:** `free-without-zeroize`
- **CWE:** CWE-226
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

C/C++: free()/R_Free()/Free()/delete[] of an identifier matching
key|secret|seed|pass|sk|priv|nonce with no
explicit_bzero/memset_s/sodium_memzero/OPENSSL_cleanse/SecureZeroMemory
on the same identifier earlier in the function (plain memset right
before free is also flagged, as it may be elided) Checked here: c,
cpp.

## Reported

```
free(sk);
```

## Not reported

```
sodium_memzero(sk, sklen); free(sk);
```

## Suppress it

Put `rkanary: ignore RC5023` in a comment on the line, or on the line above.

