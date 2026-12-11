# RC5044: Missing Cryptographic Step

- **Rule:** `RC5044`
- **Slug:** `missing-crypto-step`
- **CWE:** CWE-325
- **Severity:** error
- **Precision:** medium
- **Languages:** java, c, cpp, r

## What it reports

Crypto API misuse missing a step: AES-GCM decrypt without tag verify
(EVP_DecryptFinal_ex result unchecked, GCM decrypt with no
setAuthTag), CBC encryption without MAC (aes_cbc_encrypt / AES/CBC
with no hmac in the module), KDF missing salt (pbkdf2 with
literal/empty salt), RSA without padding (RSA_NO_PADDING, Cipher
RSA/ECB/NoPadding). Checked here: java, c, cpp, r.

## Reported

```
Cipher.getInstance("RSA/ECB/NoPadding")
```

## Not reported

```
Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding")
```

## Suppress it

Put `rkanary: ignore RC5044` in a comment on the line, or on the line above.

