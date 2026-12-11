# RC5056: Covert Timing Channel

- **Rule:** `RC5056`
- **Slug:** `non-constant-time-compare`
- **CWE:** CWE-385, CWE-1229
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp, python, javascript, typescript, php

## What it reports

Secret-dependent timing (the static form is CWE-208): equality of
values named token|secret|hmac|mac|signature|digest|password|api_key
using ==, !=, strcmp, memcmp, identical(), equals(), === instead of a
constant-time compare (hmac.compare_digest, CRYPTO_memcmp,
MessageDigest.isEqual, crypto.timingSafeEqual,
subtle.ConstantTimeCompare, hash_equals); early-return byte loops over
such buffers Checked here: c, cpp, python, javascript, typescript,
php.

## Reported

```
if (memcmp(mac, expected, 32) == 0) ok();
```

## Not reported

```
if (CRYPTO_memcmp(mac, expected, 32) == 0) ok();
```

## Suppress it

Put `rkanary: ignore RC5056` in a comment on the line, or on the line above.

