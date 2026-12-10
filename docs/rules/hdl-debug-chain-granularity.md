# RC8074: Incorrect Chaining or Granularity of Debug Components

- **Rule:** `RC8074`
- **Slug:** `hdl-debug-chain-granularity`
- **CWE:** CWE-1296
- **Severity:** warning
- **Precision:** low
- **Languages:** verilog

## What it reports

JTAG/debug chain: TAP or DAP instances where a secured TAP's tdo/tdi is
chained to an open TAP, or a single debug enable bit gates multiple
domains of different security levels. Checked here: verilog.

## Reported

```
assign tap_sec_tdi = tap_open_tdo;
```

## Not reported

```
assign tap_sec_tdi = sec_unlocked ? tap_open_tdo : 1'b0;
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC8074` in a comment on the line, or on the line above.

