# RC8009: Sensitive Non-Volatile Information Not Protected During Debug

- **Rule:** `RC8009`
- **Slug:** `hdl-fuse-readable-in-debug`
- **CWE:** CWE-1243
- **Severity:** error
- **Precision:** low
- **Languages:** verilog

## What it reports

fuse/OTP/efuse data routed to debug/JTAG/scan readout muxes when debug
enable is asserted without lifecycle/auth gating Checked here:
verilog.

## Reported

```
assign dbg_rdata = dbg_en ? fuse_key : 32'h0;
```

## Not reported

```
assign dbg_rdata = (dbg_en && lc_dev_state) ? fuse_status : 32'h0;
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC8009` in a comment on the line, or on the line above.

