# RC8084: Hardware Simulation / Synthesis Mismatch

- **Rule:** `RC8084`
- **Slug:** `hdl-sim-synth-mismatch`
- **CWE:** CWE-1461
- **Severity:** warning
- **Precision:** high
- **Languages:** verilog

## What it reports

Incomplete sensitivity lists (always @(a) reading b), initial
blocks/#delays/$display in synthesis filelists, casex/casez with x,
full_case/parallel_case pragmas, X-assignments, latches from
incomplete combinational assignment. Checked here: verilog.

## Reported

```
always @(a) y = a & b;
```

## Not reported

```
always @(*) y = a & b;
```

## Suppress it

Put `rkanary: ignore RC8084` in a comment on the line, or on the line above.

