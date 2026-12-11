# RC5148: Incomplete Comparison with Missing Factors

- **Rule:** `RC5148`
- **Slug:** `partial-compare`
- **CWE:** CWE-1023
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp, javascript, typescript, python

## What it reports

comparison that omits part of the value: strncmp/memcmp with length
from the shorter/user operand (strlen(input)), startsWith/substr
prefix compare of secrets or tokens, comparing only selected fields of
a credential struct Checked here: c, cpp, javascript, typescript,
python.

## Reported

```
strncmp(user_pw, real_pw, strlen(user_pw)) == 0
```

## Not reported

```
strlen(user_pw) == strlen(real_pw) && CRYPTO_memcmp(user_pw, real_pw, strlen(real_pw)) == 0
```

## Suppress it

Put `rkanary: ignore RC5148` in a comment on the line, or on the line above.

