# RC5090: Sensitive Data Storage in Improperly Locked Memory

- **Rule:** `RC5090`
- **Slug:** `unlocked-secret-memory`
- **CWE:** CWE-591
- **Severity:** note
- **Precision:** low
- **Languages:** c, cpp

## What it reports

Buffers whose names match key|secret|password|seed|priv allocated with
malloc/new/stack arrays in files that never call
mlock/VirtualLock/sodium_malloc/sodium_mlock/OPENSSL_secure_malloc; or
an mlock() whose return value is ignored. R: secret raw vectors kept
in package-level environments (no locking possible in R) flagged note.
Checked here: c, cpp.

## Reported

```
unsigned char key[32]; RAND_bytes(key, 32);
```

## Not reported

```
unsigned char *key = sodium_malloc(32); randombytes_buf(key, 32);
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC5090` in a comment on the line, or on the line above.

