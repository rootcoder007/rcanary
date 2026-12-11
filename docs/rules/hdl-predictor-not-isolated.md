# RC8081: Exposure of Sensitive Information caused by Shared Microarchitectural Predictor State that Influences Transient Execution

- **Rule:** `RC8081`
- **Slug:** `hdl-predictor-not-isolated`
- **CWE:** CWE-1423
- **Severity:** warning
- **Precision:** low
- **Languages:** verilog

## What it reports

Branch/return predictor arrays (names *btb*, *bht*, *ras*, *pred*)
whose index/tag computation does not include
privilege/ASID/VMID/security-state signals and which have no flush on
privilege or context switch. Checked here: verilog.

## Reported

```
assign btb_idx = pc[11:2];
```

## Not reported

```
assign btb_idx = pc[11:2] ^ {asid, priv};
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC8081` in a comment on the line, or on the line above.

