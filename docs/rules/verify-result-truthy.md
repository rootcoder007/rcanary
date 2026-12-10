# RC5048: Improper Verification of Cryptographic Signature

- **Rule:** `RC5048`
- **Slug:** `verify-result-truthy`
- **CWE:** CWE-347
- **Severity:** error
- **Precision:** high
- **Languages:** c, cpp

## What it reports

C lexer: EVP_VerifyFinal / EVP_DigestVerifyFinal / EVP_DigestVerify /
X509_verify / RSA_verify / DSA_verify / ECDSA_verify result used
directly as a truthy if() condition or with !, instead of compared ==
1 (these return -1 on error, which is truthy); also result discarded
as an expression statement. Checked here: c, cpp.

## Reported

```
if (EVP_VerifyFinal(ctx, sig, n, pk)) ok();
```

## Not reported

```
if (EVP_VerifyFinal(ctx, sig, n, pk) == 1) ok();
```

## Suppress it

Put `rcanary: ignore RC5048` in a comment on the line, or on the line above.

