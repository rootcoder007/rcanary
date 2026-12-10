# RC4071: Incorrect Implementation of Authentication Algorithm

- **Rule:** `RC4071`
- **Slug:** `home-grown-auth-algorithm`
- **CWE:** CWE-303
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, python, javascript, typescript

## What it reports

Hand-rolled auth primitives: password/token compared with
==/identical()/strcmp/equals instead of constant-time compare; HMAC
built as hash(key + msg); custom JWT parsing (split('.') + base64
decode without a JWT library verify). Checked here: r, python,
javascript, typescript.

## Reported

```
if (identical(digest(paste0(key, msg)), sig)) ok()
```

## Not reported

```
if (isTRUE(openssl::sha256(msg, key = key) == sig)) ok()
```

## Suppress it

Put `rcanary: ignore RC4071` in a comment on the line, or on the line above.

