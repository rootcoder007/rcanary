# RC8068: Improper Handling of Overlap Between Protected Memory Ranges

- **Rule:** `RC8068`
- **Slug:** `overlapping-protected-ranges`
- **CWE:** CWE-1260
- **Severity:** warning
- **Precision:** low
- **Languages:** c, cpp

## What it reports

Literal region tables (MPU_REGION base/size, pmpaddr/pmpcfg,
ARM_MPU_RBAR) with overlapping ranges of differing permissions; HDL
range checkers with multiple base/limit pairs and no overlap-priority
logic (no lowest-index-wins or overlap reject). Checked here: c, cpp.

## Reported

```
{0x20000000, 64K, RW}, {0x20008000, 4K, RO}
```

## Not reported

```
{0x20000000, 32K, RW}, {0x20008000, 4K, RO}
```

## Suppress it

Put `rcanary: ignore RC8068` in a comment on the line, or on the line above.

