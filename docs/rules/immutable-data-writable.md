# RC8028: Assumed-Immutable Data is Stored in Writable Memory

- **Rule:** `RC8028`
- **Slug:** `immutable-data-writable`
- **CWE:** CWE-1282
- **Severity:** warning
- **Precision:** medium
- **Languages:** verilog, c, cpp

## What it reports

Storage named rom|boot*|devid|device_id|otp|fuse|*_immutable written
via a bus write path in HDL; C/C++ globals for bootloader images,
device IDs or public keys declared without const (placed in writable
.data). Checked here: verilog, c, cpp.

## Reported

```
if (we && addr==DEVID_A) devid <= wdata;
```

## Not reported

```
assign devid = DEVID_CONST;
```

## Suppress it

Put `rcanary: ignore RC8028` in a comment on the line, or on the line above.

