# RC8054: Failure to Disable Reserved Bits

- **Rule:** `RC8054`
- **Slug:** `hdl-writable-reserved-bits`
- **CWE:** CWE-1209
- **Severity:** warning
- **Precision:** low
- **Languages:** verilog

## What it reports

Register fields named rsvd/reserved (from field maps, SystemRDL, or
slice comments) that are assigned from bus write data, or full-width
`reg <= wdata` writes to registers whose definition declares reserved
bits; reserved bits not tied to 0/read-only. Checked here: verilog.

## Reported

```
ctrl_q <= pwdata; // bits [31:8] reserved
```

## Not reported

```
ctrl_q[7:0] <= pwdata[7:0]; // bits [31:8] reserved
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC8054` in a comment on the line, or on the line above.

