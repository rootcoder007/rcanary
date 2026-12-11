# RC4172: Use of a One-Way Hash with a Predictable Salt

- **Rule:** `RC4172`
- **Slug:** `predictable-salt`
- **CWE:** CWE-760
- **Severity:** error
- **Precision:** high
- **Languages:** r, python, javascript, typescript

## What it reports

salt argument of a KDF/hash (sodium::scrypt(salt =),
openssl::scrypt/pbkdf2 salt, bcrypt::hashpw(salt =),
hashlib.pbkdf2_hmac/scrypt salt, crypto.pbkdf2Sync salt,
PKCS5_PBKDF2_HMAC salt) that is a string literal, a constant, the
username, or derived from time/set.seed/sample after a fixed seed
Checked here: r, python, javascript, typescript.

## Reported

```
sodium::scrypt(charToRaw(pw), salt = charToRaw("static-salt-123"))
```

## Not reported

```
sodium::scrypt(charToRaw(pw), salt = sodium::random(32))
```

## Suppress it

Put `rkanary: ignore RC4172` in a comment on the line, or on the line above.

