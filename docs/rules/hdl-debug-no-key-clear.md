# RC8016: Exposure of Sensitive System Information Due to Uncleared Debug Information

- **Rule:** `RC8016`
- **Slug:** `hdl-debug-no-key-clear`
- **CWE:** CWE-1258
- **Severity:** warning
- **Precision:** medium
- **Languages:** verilog

## What it reports

Module with a debug-mode signal (debug|dbg|jtag|test_mode) and
registers named key|secret|*_iv|round_key: flag when no branch on the
debug signal assigns those registers to zero. Checked here: verilog.

## Reported

```
if (debug_en) dbg_out <= key_reg;
```

## Not reported

```
if (debug_en) begin dbg_out <= 32'h0; key_reg <= '0; end
```

## Suppress it

Put `rcanary: ignore RC8016` in a comment on the line, or on the line above.

