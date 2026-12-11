# RC8006: Security-Sensitive Hardware Controls with Missing Lock Bit Protection

- **Rule:** `RC8006`
- **Slug:** `hdl-register-missing-lock`
- **CWE:** CWE-1233
- **Severity:** warning
- **Precision:** low
- **Languages:** verilog

## What it reports

design has lock bit(s); security-sensitive registers (names *key*,
*fuse*, *ctrl*, *cfg*, *pmp*, *mpu*) whose write enable does not
reference any lock signal Checked here: verilog.

## Reported

```
if (we && addr == CFG) cfg <= wdata;
```

## Not reported

```
if (we && addr == CFG && !cfg_lock) cfg <= wdata;
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC8006` in a comment on the line, or on the line above.

