# RC4063: Weak Encoding for Password

- **Rule:** `RC4063`
- **Slug:** `password-weak-encoding`
- **CWE:** CWE-261
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, python

## What it reports

Secret-named variable passed to base64enc::base64encode,
openssl::base64_encode, jsonlite::base64_enc, chartr() (rot13), rev(),
or charToRaw/xor, with result stored or sent. Checked here: r, python.

## Reported

```
cfg$pw <- openssl::base64_encode(password)
```

## Not reported

```
cfg$pw <- sodium::password_store(password)
```

## Suppress it

Put `rcanary: ignore RC4063` in a comment on the line, or on the line above.

