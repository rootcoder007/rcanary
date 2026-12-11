# RC8039: Hardware Allows Activation of Test or Debug Logic at Runtime

- **Rule:** `RC8039`
- **Slug:** `hdl-runtime-debug-enable`
- **CWE:** CWE-1313
- **Severity:** error
- **Precision:** medium
- **Languages:** verilog

## What it reports

Debug/test enable signals (dbg_en|jtag_en|test_mode|scan_en|dft_*)
assigned from a bus-writable register or wdata, not from lifecycle
state/fuse or a sticky lock. Checked here: verilog.

## Reported

```
if (we && addr==DBG) dbg_en <= wdata[0];
```

## Not reported

```
assign dbg_en = lc_state_is_dev;
```

## Suppress it

Put `rkanary: ignore RC8039` in a comment on the line, or on the line above.

