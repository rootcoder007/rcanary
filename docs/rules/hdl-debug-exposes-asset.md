# RC8062: Internal Asset Exposed to Unsafe Debug Access Level or State

- **Rule:** `RC8062`
- **Slug:** `hdl-debug-exposes-asset`
- **CWE:** CWE-1244
- **Severity:** error
- **Precision:** medium
- **Languages:** verilog

## What it reports

Asset read paths (registers named *key*, *secret*, *fuse*) multiplexed
onto debug/JTAG/scan outputs (tdo, dbg_rdata, scan_out) when a debug
enable is set without a lifecycle/authentication condition
(*lc_state*, *dbg_auth*, *unlocked*). Checked here: verilog.

## Reported

```
assign dbg_rdata = dbg_en ? key_q : 32'h0;
```

## Not reported

```
assign dbg_rdata = (dbg_en && dbg_auth) ? status_q : 32'h0;
```

## Suppress it

Put `rcanary: ignore RC8062` in a comment on the line, or on the line above.

