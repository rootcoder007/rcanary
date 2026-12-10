# RC8002: On-Chip Debug and Test Interface With Improper Access Control

- **Rule:** `RC8002`
- **Slug:** `hdl-debug-no-access-control`
- **CWE:** CWE-1191
- **Severity:** warning
- **Precision:** low
- **Languages:** verilog

## What it reports

register/memory write or read paths driven from JTAG/debug TAP signals
(tck/tdi/tms, dbg_*, dmi_*) where the enabling condition contains no
authentication/unlock signal (auth*, unlock*, dbg_en_auth, lifecycle
state) Checked here: verilog.

## Reported

```
always @(posedge tck) if (dbg_wr) secret_reg <= tdi_data;
```

## Not reported

```
always @(posedge tck) if (dbg_wr && dbg_unlocked) secret_reg <= tdi_data;
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC8002` in a comment on the line, or on the line above.

