# RC4190: Use of Password Hash Instead of Password for Authentication

- **Rule:** `RC4190`
- **Slug:** `pass-the-hash-compare`
- **CWE:** CWE-836
- **Severity:** error
- **Precision:** medium
- **Languages:** r, python

## What it reports

login check compares a request-supplied value directly with a stored
hash (identical/==/compare against a column or variable named *hash*)
without a hash/verify call on the input (sodium::password_verify,
bcrypt::checkpw, argon2) Checked here: r, python.

## Reported

```
ok <- identical(req$body$pwhash, user$pwhash)
```

## Not reported

```
ok <- sodium::password_verify(user$pwhash, req$body$password)
```

## Suppress it

Put `rkanary: ignore RC4190` in a comment on the line, or on the line above.

