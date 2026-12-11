# RC5046: Improper Handling of Insufficient Entropy in TRNG

- **Rule:** `RC5046`
- **Slug:** `unchecked-entropy-source`
- **CWE:** CWE-333
- **Severity:** error
- **Precision:** high
- **Languages:** c, cpp

## What it reports

TRNG/OS entropy calls whose failure or short read is not handled:
getrandom/getentropy/RAND_bytes/BCryptGenRandom result discarded or
compared only != 0 (RAND_bytes returns 1/0/-1); reads of /dev/random
with fread result unchecked; Rust OsRng try_fill_bytes
.unwrap_or_default. Checked here: c, cpp.

## Reported

```
RAND_bytes(key, 32);
```

## Not reported

```
if (RAND_bytes(key, 32) != 1) abort();
```

## Suppress it

Put `rkanary: ignore RC5046` in a comment on the line, or on the line above.

