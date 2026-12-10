# RC8075: Hardware Logic Contains Race Conditions

- **Rule:** `RC8075`
- **Slug:** `hdl-race-condition`
- **CWE:** CWE-1298
- **Severity:** warning
- **Precision:** high
- **Languages:** verilog

## What it reports

Blocking assignments (=) in clocked always/always_ff; non-blocking in
combinational; same reg driven from multiple always blocks;
combinational loops; clock-domain crossings without synchronizer
(signal from clk_a process read in clk_b process without 2-flop sync).
Checked here: verilog.

## Reported

```
always @(posedge clk) begin a = b; c = a; end
```

## Not reported

```
always @(posedge clk) begin a <= b; c <= a; end
```

## Suppress it

Put `rcanary: ignore RC8075` in a comment on the line, or on the line above.

