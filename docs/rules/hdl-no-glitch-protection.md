# RC8010: Improper Protection Against Voltage and Clock Glitches

- **Rule:** `RC8010`
- **Slug:** `hdl-no-glitch-protection`
- **CWE:** CWE-1247
- **Severity:** note
- **Precision:** low
- **Languages:** verilog

## What it reports

security FSMs/comparators without glitch hardening: no
glitch/voltage/clock monitor instance in a design with
crypto/secure-boot blocks, security decisions from a single-bit
compare, FSM state encodings with Hamming distance 1 and no
default/error state Checked here: verilog.

## Reported

```
assign boot_ok = (sig_check == 1'b1);
```

## Not reported

```
assign boot_ok = (sig_check == 8'hA5) && (sig_check_n == 8'h5A);
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC8010` in a comment on the line, or on the line above.

