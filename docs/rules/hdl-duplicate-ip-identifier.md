# RC8052: Improper Identifier for IP Block used in System-On-Chip (SOC)

- **Rule:** `RC8052`
- **Slug:** `hdl-duplicate-ip-identifier`
- **CWE:** CWE-1192
- **Severity:** warning
- **Precision:** medium
- **Languages:** verilog

## What it reports

Instances of bus masters whose identifier ports (*_sai, *_id,
*master_id*, *srcid*) are tied to the same constant, or driven from a
software-writable register rather than a localparam/strap. Checked
here: verilog.

## Reported

```
u_dma dma(.m_sai(8'h01)); u_cpu cpu(.m_sai(8'h01));
```

## Not reported

```
u_dma dma(.m_sai(8'h02)); u_cpu cpu(.m_sai(8'h01));
```

## Suppress it

Put `rkanary: ignore RC8052` in a comment on the line, or on the line above.

