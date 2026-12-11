# RC4080: Predictable from Observable State

- **Rule:** `RC4080`
- **Slug:** `time-based-token`
- **CWE:** CWE-341
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, python

## What it reports

Secret-/id-named variable (token|session|nonce|secret|key|reset)
assigned from an expression containing Sys.time(), Sys.getpid(),
proc.time(), date(), or a counter, without an openssl/sodium RNG call.
Checked here: r, python.

## Reported

```
session_id <- digest::digest(paste(Sys.time(), Sys.getpid()))
```

## Not reported

```
session_id <- paste(openssl::rand_bytes(16), collapse = "")
```

## Suppress it

Put `rkanary: ignore RC4080` in a comment on the line, or on the line above.

