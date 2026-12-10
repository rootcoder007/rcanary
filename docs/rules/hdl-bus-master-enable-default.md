# RC8040: Improper Setting of Bus Controlling Capability in Fabric End-point

- **Rule:** `RC8040`
- **Slug:** `hdl-bus-master-enable-default`
- **CWE:** CWE-1315
- **Severity:** warning
- **Precision:** medium
- **Languages:** verilog

## What it reports

Bus-master-enable bits (bme|bus_master_en|*_master_en) in endpoint
configuration reset to 1 or writable without privilege term. Checked
here: verilog.

## Reported

```
if(!rst_n) bme <= 1'b1;
```

## Not reported

```
if(!rst_n) bme <= 1'b0;
```

## Suppress it

Put `rcanary: ignore RC8040` in a comment on the line, or on the line above.

