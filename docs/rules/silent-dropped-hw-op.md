# RC8082: Missing Security-Relevant Feedback for Unexecuted Operations in Hardware Interface

- **Rule:** `RC8082`
- **Slug:** `silent-dropped-hw-op`
- **CWE:** CWE-1429
- **Severity:** warning
- **Precision:** medium
- **Languages:** verilog

## What it reports

HDL: bus slave error responses tied OK (pslverr = 0, hresp = OKAY,
bresp/rresp = 2'b00 constant) in modules that drop writes on
lock/permission failure; C drivers: return value of register-write/HAL
functions (HAL_*, *_write_reg) ignored. Checked here: verilog.

## Reported

```
assign pslverr = 1'b0; always @(posedge clk) if (we && !lock) reg_q <= pwdata;
```

## Not reported

```
assign pslverr = we && lock; always @(posedge clk) if (we && !lock) reg_q <= pwdata;
```

## Suppress it

Put `rkanary: ignore RC8082` in a comment on the line, or on the line above.

