# RC4614: Use of Hard-coded Cryptographic Key

- **Rule:** `RC4614`
- **Slug:** `hardcoded-crypto-key`
- **CWE:** CWE-321
- **Severity:** error
- **Precision:** high
- **Languages:** r, c, cpp

## What it reports

Extend RC1006: string or raw literal (charToRaw("..."), as.raw(c(...)),
openssl::sha256("literal")) passed as key= to
openssl::aes_*_encrypt/decrypt,
sodium::data_encrypt/auth_encrypt/data_tag, digest::hmac,
openssl::sha256(key=). C: literal or static const array passed as key
arg of EVP_EncryptInit_ex/EVP_DecryptInit_ex/HMAC. Checked here: r, c,
cpp.

## Reported

```
openssl::aes_cbc_encrypt(x, key = openssl::sha256(charToRaw("mykey")))
```

## Not reported

```
openssl::aes_cbc_encrypt(x, key = keyring_key())
```

## Suppress it

Put `rcanary: ignore RC4614` in a comment on the line, or on the line above.

