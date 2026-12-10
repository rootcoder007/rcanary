# RC8073: Access Control Check Implemented After Asset is Accessed

- **Rule:** `RC8073`
- **Slug:** `hdl-access-after-asset`
- **CWE:** CWE-1280
- **Severity:** error
- **Precision:** low
- **Languages:** verilog

## What it reports

Asset read/write (rdata <= mem[addr], mem[addr] <= wdata) executed in a
branch not dominated by the access-check result, or check computed in
a later cycle than the data is registered/returned. Checked here:
verilog.

## Reported

```
rdata_q <= mem[addr]; if (!acc_ok) err <= 1;
```

## Not reported

```
if (acc_ok) rdata_q <= mem[addr]; else err <= 1;
```

## Suppress it

Put `rcanary: ignore RC8073` in a comment on the line, or on the line above.

