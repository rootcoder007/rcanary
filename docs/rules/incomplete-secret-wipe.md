# RC8035: Insufficient or Incomplete Data Removal within Hardware Component

- **Rule:** `RC8035`
- **Slug:** `incomplete-secret-wipe`
- **CWE:** CWE-1301
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

Wipe of a secret that does not cover it: memset/explicit_bzero(key, 0,
sizeof(ptr)) where key is a pointer, length smaller than declared
array, plain memset of a secret right before free/return (dead-store
eliminated); HDL zeroization loop over key storage with bound < array
size. Checked here: c, cpp.

## Reported

```
void wipe(uint8_t *key) { memset(key, 0, sizeof(key)); }
```

## Not reported

```
void wipe(uint8_t *key, size_t n) { explicit_bzero(key, n); }
```

## Suppress it

Put `rcanary: ignore RC8035` in a comment on the line, or on the line above.

