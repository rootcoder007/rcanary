# RC4076: Generation of Predictable IV with CBC Mode

- **Rule:** `RC4076`
- **Slug:** `predictable-cbc-iv`
- **CWE:** CWE-329, CWE-1204
- **Severity:** error
- **Precision:** medium
- **Languages:** r, c, cpp

## What it reports

iv= argument of openssl::aes_cbc_encrypt is a literal, raw(16), rep(0,
16), a constant, derived from sample()/runif() (RC1011 engine), or
reused variable; C: EVP_*_cbc() with iv from a static array. Checked
here: r, c, cpp.

## Reported

```
openssl::aes_cbc_encrypt(x, key, iv = raw(16))
```

## Not reported

```
openssl::aes_cbc_encrypt(x, key, iv = openssl::rand_bytes(16))
```

## Suppress it

Put `rkanary: ignore RC4076` in a comment on the line, or on the line above.

