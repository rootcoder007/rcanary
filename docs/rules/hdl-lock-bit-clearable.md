# RC8004: Improper Prevention of Lock Bit Modification

- **Rule:** `RC8004`
- **Slug:** `hdl-lock-bit-clearable`
- **CWE:** CWE-1231
- **Severity:** error
- **Precision:** medium
- **Languages:** verilog, vhdl

## What it reports

register named *lock* written in an always/process block where the
write condition does not include the lock's own value (lock can be
cleared by a later write); sticky lock should only set until reset
Checked here: verilog, vhdl.

## Reported

```
always @(posedge clk) if (we) lock <= wdata[0];
```

## Not reported

```
always @(posedge clk) if (we && !lock) lock <= lock | wdata[0];
```

## Suppress it

Put `rkanary: ignore RC8004` in a comment on the line, or on the line above.

