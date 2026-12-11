# RC4060: Storing Passwords in a Recoverable Format

- **Rule:** `RC4060`
- **Slug:** `recoverable-password-storage`
- **CWE:** CWE-257
- **Severity:** warning
- **Precision:** low
- **Languages:** r, python, php, javascript, typescript

## What it reports

Password-named value passed to a reversible cipher
(openssl::aes_*_encrypt, Fernet.encrypt, openssl_encrypt,
Cipher.getInstance(...).doFinal, crypto.createCipheriv) and the result
written to a DB/file sink, where no password-hash API
(sodium::password_store, bcrypt, argon2, password_hash, PBKDF2)
appears in the project. Checked here: r, python, php, javascript,
typescript.

## Reported

```
db$execute("INSERT ...", aes_cbc_encrypt(pw, key))
```

## Not reported

```
db$execute("INSERT ...", sodium::password_store(pw))
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC4060` in a comment on the line, or on the line above.

