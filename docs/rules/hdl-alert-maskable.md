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

## Suppress it

Put `rcanary: ignore RC8078` in a comment on the line, or on the line above.

