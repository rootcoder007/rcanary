# RC8032: Incorrect Conversion of Security Identifiers

- **Rule:** `RC8032`
- **Slug:** `hdl-id-conversion-lossy`
- **CWE:** CWE-1292
- **Severity:** warning
- **Precision:** low
- **Languages:** verilog

## What it reports

Bridge/converter assigning an outgoing security ID from an incoming one
with width truncation (out_sai = in_sai[N:0] narrower than in_sai),
constant assignment of a trusted ID, or lookup table with uncovered
input values. Checked here: verilog.

## Reported

```
assign axi_sai = ahb_master_id[1:0];
```

## Not reported

```
assign axi_sai = sai_map(ahb_master_id);
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC8032` in a comment on the line, or on the line above.

