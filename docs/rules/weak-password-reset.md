# RC4151: Weak Password Recovery Mechanism for Forgotten Password

- **Rule:** `RC4151`
- **Slug:** `weak-password-reset`
- **CWE:** CWE-640
- **Severity:** error
- **Precision:** medium
- **Languages:** r, python, javascript, typescript, php

## What it reports

in functions/routes named *reset*|*forgot*|*recover*: token built from
a non-cryptographic RNG (R sample/runif, Math.random, random.random,
rand, mt_rand), from time/user id, or without expiry; handler that
returns/emails the stored password; security-question comparison as
sole gate Checked here: r, python, javascript, typescript, php.

## Reported

```
token <- paste(sample(letters, 8), collapse = "")
```

## Not reported

```
token <- paste(openssl::rand_bytes(32), collapse = "")
```

## Suppress it

Put `rkanary: ignore RC4151` in a comment on the line, or on the line above.

