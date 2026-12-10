# RC8060: Use of a Cryptographic Primitive with a Risky Implementation

- **Rule:** `RC8060`
- **Slug:** `homegrown-crypto-primitive`
- **CWE:** CWE-1240
- **Severity:** warning
- **Precision:** low
- **Languages:** c, cpp, verilog

## What it reports

Hand-rolled crypto: AES S-box/SHA-256 round constants
(0x63,0x7c,0x77... / 0x428a2f98) or crypto-named modules (aes*, sha*,
rsa*, ecc*) implemented in the repo rather than vendored from a vetted
library/core; datapaths with key-dependent branches/table lookups.
Checked here: c, cpp, verilog.

## Reported

```
static const uint8_t sbox[256] = {0x63, 0x7c, 0x77, 0x7b};
```

## Not reported

```
#include <openssl/evp.h>
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC8060` in a comment on the line, or on the line above.

