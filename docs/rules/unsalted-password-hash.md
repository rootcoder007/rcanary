# RC4171: Use of a One-Way Hash without a Salt

- **Rule:** `RC4171`
- **Slug:** `unsalted-password-hash`
- **CWE:** CWE-759, CWE-916
- **Severity:** error
- **Precision:** medium
- **Languages:** r, python, javascript, typescript, php, java

## What it reports

password-named value (password, passwd, pw, pin, passphrase) hashed
with a plain digest: R digest::digest(pw, algo = "sha256"/"md5"),
openssl::sha256/sha512/md5(pw) without key/salt, rlang::hash(pw);
Python hashlib.sha*(pw); JS crypto.createHash(...).update(pw); PHP
hash("sha256", $pw)/md5($pw); C SHA256(pw...); suggest
sodium::password_store, bcrypt::hashpw, openssl::scrypt with random
salt Checked here: r, python, javascript, typescript, php, java.

## Reported

```
stored <- openssl::sha256(input$password)
```

## Not reported

```
stored <- sodium::password_store(input$password)
```

## Suppress it

Put `rcanary: ignore RC4171` in a comment on the line, or on the line above.

