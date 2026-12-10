# RC8041: Fabric-Address Map Allows Programming of Unwarranted Overlaps of Protected and Unprotected Ranges

- **Rule:** `RC8041`
- **Slug:** `hdl-address-range-overlap`
- **CWE:** CWE-1316
- **Severity:** warning
- **Precision:** low
- **Languages:** c, cpp, verilog

## What it reports

Address-map constants (localparam/#define *_BASE/*_LIMIT/*_SIZE) where
a protected range overlaps an unprotected range; programmable range
registers with no overlap comparator. Checked here: c, cpp, verilog.

## Reported

```
#define SEC_BASE 0x1000
#define SEC_LIMIT 0x1FFF
#define PUB_BASE 0x1800
```

## Not reported

```
#define SEC_BASE 0x1000
#define SEC_LIMIT 0x1FFF
#define PUB_BASE 0x2000
```

## Suppress it

Put `rcanary: ignore RC8041` in a comment on the line, or on the line above.

