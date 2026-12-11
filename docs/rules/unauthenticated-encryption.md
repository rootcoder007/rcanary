# RC4157: Reliance on Obfuscation or Encryption of Security-Relevant Inputs without Integrity Checking

- **Rule:** `RC4157`
- **Slug:** `unauthenticated-encryption`
- **CWE:** CWE-649
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, python, javascript, typescript

## What it reports

symmetric encryption without authentication on data that round-trips
through the client or storage: R
openssl::aes_cbc_encrypt/aes_ctr_encrypt (and *_decrypt of
request/cookie data) with no openssl::sha256(key=)/hmac verify; C
EVP_aes_*_cbc/ctr, AES_cbc_encrypt without HMAC/EVP_MAC; Python
AES.MODE_CBC/MODE_CTR/MODE_ECB; Java
Cipher.getInstance("AES/CBC/..."); plus base64/XOR "obfuscation" of
tokens Checked here: r, python, javascript, typescript.

## Reported

```
ct <- openssl::aes_cbc_encrypt(serialize(state, NULL), key)
```

## Not reported

```
ct <- openssl::aes_gcm_encrypt(serialize(state, NULL), key)
```

## Suppress it

Put `rkanary: ignore RC4157` in a comment on the line, or on the line above.

