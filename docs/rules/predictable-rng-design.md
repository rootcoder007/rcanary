# RC8061: Use of Predictable Algorithm in Random Number Generator

- **Rule:** `RC8061`
- **Slug:** `predictable-rng-design`
- **CWE:** CWE-1241
- **Severity:** warning
- **Precision:** medium
- **Languages:** verilog, c, cpp

## What it reports

HDL: LFSR (shift register with XOR feedback taps) or counter feeding
signals named *key*, *nonce*, *iv*, *challenge*, *rand* used for
security; software: rand()/random()/Mersenne (R runif/sample, Python
random) building keys/tokens. Checked here: verilog, c, cpp.

## Reported

```
assign nonce = lfsr_q;
```

## Not reported

```
assign nonce = trng_q;
```

## Suppress it

Put `rcanary: ignore RC8061` in a comment on the line, or on the line above.

