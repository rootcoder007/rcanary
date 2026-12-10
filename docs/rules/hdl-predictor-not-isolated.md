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

## Suppress it

Put `rcanary: ignore RC8081` in a comment on the line, or on the line above.

