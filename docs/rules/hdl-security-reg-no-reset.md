# RC8023: Uninitialized Value on Reset for Registers Holding Security Settings

- **Rule:** `RC8023`
- **Slug:** `hdl-security-reg-no-reset`
- **CWE:** CWE-1271
- **Severity:** error
- **Precision:** medium
- **Languages:** verilog

## What it reports

Sequential block with reset branch that does not assign every register
named lock|key|sec*|en_*|policy|cfg_* written elsewhere in that block,
or such registers declared with no reset path at all. Checked here:
verilog.

## Reported

```
always_ff @(posedge clk) lock <= lock_n;
```

## Not reported

```
always_ff @(posedge clk or negedge rst_n) if (!rst_n) lock <= 1'b0; else lock <= lock_n;
```

## Suppress it

Put `rkanary: ignore RC8023` in a comment on the line, or on the line above.

