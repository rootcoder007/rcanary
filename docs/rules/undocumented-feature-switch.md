# RC8008: Inclusion of Undocumented Features or Chicken Bits

- **Rule:** `RC8008`
- **Slug:** `undocumented-feature-switch`
- **CWE:** CWE-1242
- **Severity:** warning
- **Precision:** low
- **Languages:** verilog, r

## What it reports

HDL: register bits/inputs named chicken*, *_defeature*,
hidden/test-mode/backdoor that alter security behaviour and are not
listed in the register map docs; software: undocumented env
vars/options that disable security checks
(Sys.getenv("*_SKIP_*"/"*_DEBUG*") guarding auth/verify) Checked here:
verilog, r.

## Reported

```
if (chicken_bits[3]) skip_auth <= 1'b1;
```

## Not reported

```
if (cfg_feature_en[3]) fast_path <= 1'b1;
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC8008` in a comment on the line, or on the line above.

