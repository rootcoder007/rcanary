# RC8059: Improper Zeroization of Hardware Register

- **Rule:** `RC8059`
- **Slug:** `hdl-secret-not-zeroized`
- **CWE:** CWE-1239
- **Severity:** warning
- **Precision:** low
- **Languages:** verilog

## What it reports

Registers named *key*, *secret*, *seed*, *otp*, *pwd* with no
assignment to all-zeros in the reset branch or on a clear/zeroize/done
signal. Checked here: verilog.

## Reported

```
always_ff @(posedge clk) if (load) key_q <= key_i;
```

## Not reported

```
always_ff @(posedge clk) if (clear) key_q <= '0; else if (load) key_q <= key_i;
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC8059` in a comment on the line, or on the line above.

