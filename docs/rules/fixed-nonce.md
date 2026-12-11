# RC4075: Reusing a Nonce, Key Pair in Encryption

- **Rule:** `RC4075`
- **Slug:** `fixed-nonce`
- **CWE:** CWE-323
- **Severity:** error
- **Precision:** medium
- **Languages:** r

## What it reports

nonce=/iv= argument of sodium::data_encrypt/auth_encrypt/simple_encrypt
or openssl::aes_gcm_encrypt/aes_ctr_encrypt is a literal,
as.raw(c(...)), raw(n), rep(...), or a variable assigned once outside
the enclosing loop/function from a constant. Checked here: r.

## Reported

```
sodium::data_encrypt(msg, key, nonce = raw(24))
```

## Not reported

```
sodium::data_encrypt(msg, key, nonce = sodium::random(24))
```

## Suppress it

Put `rkanary: ignore RC4075` in a comment on the line, or on the line above.

