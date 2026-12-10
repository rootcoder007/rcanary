# RC8019: Hardware Logic with Insecure De-Synchronization between Control and Data Channels

- **Rule:** `RC8019`
- **Slug:** `hdl-data-before-check`
- **CWE:** CWE-1264
- **Severity:** warning
- **Precision:** low
- **Languages:** verilog

## What it reports

Data output (rdata|data_out|resp_data) assigned unconditionally or
before the security-check signal (access_ok|grant|allowed) is
evaluated: continuous assign of data path not gated by the check, or
check registered one cycle later than data. Checked here: verilog.

## Reported

```
assign rdata = mem[addr];
```

## Not reported

```
assign rdata = access_ok ? mem[addr] : '0;
```

## Suppress it

Put `rcanary: ignore RC8019` in a comment on the line, or on the line above.

