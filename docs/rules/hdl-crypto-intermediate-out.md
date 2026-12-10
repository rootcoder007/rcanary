# RC8083: Driving Intermediate Cryptographic State/Results to Hardware Module Outputs

- **Rule:** `RC8083`
- **Slug:** `hdl-crypto-intermediate-out`
- **CWE:** CWE-1431
- **Severity:** error
- **Precision:** medium
- **Languages:** verilog

## What it reports

Crypto module output ports (*data_o*, *ct*, *digest_o*, *result*)
assigned from round/state registers without gating on a done/valid
signal. Checked here: verilog.

## Reported

```
assign data_o = state_q;
```

## Not reported

```
assign data_o = done_q ? state_q : '0;
```

## Suppress it

Put `rcanary: ignore RC8083` in a comment on the line, or on the line above.

