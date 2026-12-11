# RC5124: Use of RSA Algorithm without OAEP

- **Rule:** `RC5124`
- **Slug:** `rsa-no-oaep`
- **CWE:** CWE-780
- **Severity:** warning
- **Precision:** high
- **Languages:** java, c, cpp, python, javascript, typescript, go

## What it reports

RSA encryption with PKCS#1 v1.5 or no padding:
RSA_public_encrypt(...RSA_PKCS1_PADDING|RSA_NO_PADDING),
EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PADDING) on an encrypt
ctx; Cipher.getInstance("RSA"|"RSA/ECB/PKCS1Padding"); cryptography
padding.PKCS1v15() in encrypt(); rsa.EncryptPKCS1v15;
crypto.publicEncrypt with RSA_PKCS1_PADDING; R openssl calls passing
PKCS1 padding Checked here: java, c, cpp, python, javascript,
typescript, go.

## Reported

```
Cipher c = Cipher.getInstance("RSA/ECB/PKCS1Padding");
```

## Not reported

```
Cipher c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
```

## Suppress it

Put `rkanary: ignore RC5124` in a comment on the line, or on the line above.

