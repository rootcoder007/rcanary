# RC8003: Insufficient Granularity of Access Control

- **Rule:** `RC8003`
- **Slug:** `coarse-access-control`
- **CWE:** CWE-1220
- **Severity:** note
- **Precision:** low
- **Languages:** verilog

## What it reports

HDL: one control/lock bit or one policy register gating writes to
several distinct asset address ranges in an address decoder; software:
one boolean role check (is_admin/authorized) guarding every
plumber/Flask route regardless of resource Checked here: verilog.

## Reported

```
if (!lock) case (addr) KEY_A, KEY_B, CFG: regs[addr] <= wdata; endcase
```

## Not reported

```
case (addr) KEY_A: if (!key_a_lock) regs[addr] <= wdata; CFG: if (!cfg_lock) regs[addr] <= wdata; endcase
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC8003` in a comment on the line, or on the line above.

