# RC8056: Insufficient Granularity of Address Regions Protected by Register Locks

- **Rule:** `RC8056`
- **Slug:** `hdl-coarse-lock-region`
- **CWE:** CWE-1222
- **Severity:** note
- **Precision:** low
- **Languages:** verilog

## What it reports

Lock-protected write enable whose address compare masks low address
bits (compare on addr[N:K] with K>2 or range compare) so a lock covers
a block that also contains unlocked registers listed in the register
map. Checked here: verilog.

## Reported

```
wr_ok = !(lock && addr[11:8] == 4'h1);
```

## Not reported

```
wr_ok = !(lock && addr[11:2] == KEY_REG_IDX);
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC8056` in a comment on the line, or on the line above.

