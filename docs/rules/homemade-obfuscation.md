# RC4159: Reliance on Security Through Obscurity

- **Rule:** `RC4159`
- **Slug:** `homemade-obfuscation`
- **CWE:** CWE-656
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, c, cpp

## What it reports

home-made obfuscation as protection: functions named
*encrypt*|*obfuscate*|*protect* implemented with
bitwXor/chartr/rev/base64enc/rawToChar arithmetic and no
openssl/sodium call; C XOR loop over a buffer with a constant key;
plus hardcoded keys (RC1006) and secret endpoints relying on
unguessable paths Checked here: r, c, cpp.

## Reported

```
encrypt <- function(x) chartr("abcdefghijklm", "nopqrstuvwxyz", x)
```

## Not reported

```
encrypt <- function(x, key) sodium::data_encrypt(charToRaw(x), key)
```

## Suppress it

Put `rkanary: ignore RC4159` in a comment on the line, or on the line above.

