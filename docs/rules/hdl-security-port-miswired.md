# RC8025: Hardware Child Block Incorrectly Connected to Parent System

- **Rule:** `RC8025`
- **Slug:** `hdl-security-port-miswired`
- **CWE:** CWE-1276
- **Severity:** warning
- **Precision:** medium
- **Languages:** verilog

## What it reports

Module instantiation where a security-relevant port
(lock|debug*|jtag*|sai|prot|rst*|scan*) is left unconnected .p(), tied
to a constant .p(1'b1)/.p('0), or connected to a signal of different
width. Checked here: verilog.

## Reported

```
u_aes u0 (.clk(clk), .debug_en(1'b1), .key_lock());
```

## Not reported

```
u_aes u0 (.clk(clk), .debug_en(dbg_en_q), .key_lock(key_lock_q));
```

## Suppress it

Put `rkanary: ignore RC8025` in a comment on the line, or on the line above.

