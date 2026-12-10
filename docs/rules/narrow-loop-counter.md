# RC8001: Wrap-around Error

- **Rule:** `RC8001`
- **Slug:** `narrow-loop-counter`
- **CWE:** CWE-128
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp, verilog

## What it reports

C: loop counter declared uint8_t/uint16_t/unsigned char/short/unsigned
short compared (<, <=, !=) with an int/size_t/R_xlen_t/XLENGTH() bound
(wraps, infinite loop). Verilog/SystemVerilog: counter reg incremented
(cnt <= cnt + 1) with no saturation/terminal-count comparison in the
same always block Checked here: c, cpp, verilog.

## Reported

```
for (unsigned char i = 0; i < n; i++) s += x[i];
```

## Not reported

```
for (size_t i = 0; i < n; i++) s += x[i];
```

## Suppress it

Put `rcanary: ignore RC8001` in a comment on the line, or on the line above.

