# RC5043: Use of a Key Past its Expiration Date

- **Rule:** `RC5043`
- **Slug:** `expired-key`
- **CWE:** CWE-324
- **Severity:** warning
- **Precision:** high
- **Languages:** python, c, cpp

## What it reports

Key/cert artifacts in the repo with notAfter/expires in the past (parse
PEM certs, GPG public keys, JWKS exp); code that disables expiry:
verify_exp False, X509_V_FLAG_NO_CHECK_TIME. Checked here: python, c,
cpp.

## Reported

```
jwt.decode(tok, key, algorithms=["HS256"], options={"verify_exp": False})
```

## Not reported

```
jwt.decode(tok, key, algorithms=["HS256"])
```

## Suppress it

Put `rcanary: ignore RC5043` in a comment on the line, or on the line above.

