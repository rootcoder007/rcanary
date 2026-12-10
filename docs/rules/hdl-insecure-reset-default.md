# RC8055: Incorrect Register Defaults or Module Parameters

- **Rule:** `RC8055`
- **Slug:** `hdl-insecure-reset-default`
- **CWE:** CWE-1221
- **Severity:** warning
- **Precision:** medium
- **Languages:** verilog

## What it reports

Reset branch / parameter default assigning permissive values to
security-named signals: *debug_en*/*jtag_en*/*test_mode* = 1,
*secure*/*lock*/*prot_en* = 0 where the register has no later firmware
path, parameter SECURE_MODE/DEBUG default permissive. Checked here:
verilog.

## Reported

```
if (!rst_n) jtag_unlock <= 1'b1;
```

## Not reported

```
if (!rst_n) jtag_unlock <= 1'b0;
```

## Suppress it

Put `rcanary: ignore RC8055` in a comment on the line, or on the line above.

