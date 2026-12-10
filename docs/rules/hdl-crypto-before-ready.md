# RC8072: Cryptographic Operations are Run Before Supporting Units are Ready

- **Rule:** `RC8072`
- **Slug:** `hdl-crypto-before-ready`
- **CWE:** CWE-1279
- **Severity:** warning
- **Precision:** low
- **Languages:** verilog

## What it reports

Crypto core start/enable (*start*, *go*, *en* into aes/sha/kdf
instances) not conditioned on readiness signals (*rng_ready*,
*trng_valid*, *key_valid*, *entropy_ok*, *selftest_pass*). Checked
here: verilog.

## Reported

```
assign aes_start = cmd_go;
```

## Not reported

```
assign aes_start = cmd_go && key_valid && entropy_ok;
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC8072` in a comment on the line, or on the line above.

