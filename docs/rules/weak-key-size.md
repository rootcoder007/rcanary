# RC4615: Inadequate Encryption Strength

- **Rule:** `RC4615`
- **Slug:** `weak-key-size`
- **CWE:** CWE-326
- **Severity:** warning
- **Precision:** high
- **Languages:** r, c, cpp

## What it reports

R: openssl::rsa_keygen(bits < 2048 literal), openssl::dsa_keygen(bits <
2048), openssl::ec_keygen("P-192"), openssl::des/rc4 ciphers via
openssl::encrypt(cipher="des*|rc4|bf"). C: RSA_generate_key(_ex) with
literal bits < 2048, EVP_des_*/EVP_rc4/EVP_bf_* calls. Child 328 is
RC1007. Checked here: r, c, cpp.

## Reported

```
openssl::rsa_keygen(bits = 1024)
```

## Not reported

```
openssl::rsa_keygen(bits = 3072)
```

## Suppress it

Put `rcanary: ignore RC4615` in a comment on the line, or on the line above.

