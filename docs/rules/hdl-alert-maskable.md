# RC8078: Improper Protection for Outbound Error Messages and Alert Signals

- **Rule:** `RC8078`
- **Slug:** `hdl-alert-maskable`
- **CWE:** CWE-1320
- **Severity:** warning
- **Precision:** low
- **Languages:** verilog

## What it reports

Alert/error outputs (*alert*, *err_o*, *irq*, *tamper*) gated by a
mask/enable register that is bus-writable without lock or SAI check,
or alert sticky bits clearable by any agent. Checked here: verilog.

## Reported

```
assign alert_o = alert_q & ~alert_mask_q;
```

## Not reported

```
assign alert_o = alert_q & ~(alert_mask_q & {32{~mask_lock}});
wire alert_mask_lock = mask_lock;
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC8078` in a comment on the line, or on the line above.

