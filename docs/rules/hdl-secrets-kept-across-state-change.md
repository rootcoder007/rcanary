# RC8070: Sensitive Information Uncleared Before Debug/Power State Transition

- **Rule:** `RC8070`
- **Slug:** `hdl-secrets-kept-across-state-change`
- **CWE:** CWE-1272
- **Severity:** warning
- **Precision:** low
- **Languages:** verilog

## What it reports

Transitions into debug/low-power states (state==DEBUG/SLEEP, pwr_down,
dbg_en rising) where secret registers (*key*, *secret*, *otp*) are not
cleared in the same transition logic. Checked here: verilog.

## Reported

```
if (enter_dbg) state <= DBG;
```

## Not reported

```
if (enter_dbg) begin state <= DBG; key_q <= '0; end
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC8070` in a comment on the line, or on the line above.

