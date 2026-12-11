# RC8026: Missing Protection Against Hardware Reverse Engineering Using Integrated Circuit (IC) Imaging Techniques

- **Rule:** `RC8026`
- **Slug:** `hdl-hardcoded-key`
- **CWE:** CWE-1278
- **Severity:** error
- **Precision:** medium
- **Languages:** verilog, vhdl, c, cpp

## What it reports

Key or secret constants embedded in RTL or firmware:
localparam/assign/initial of key|secret|root_key|*_seed to a wide
literal (>=64 bits) in HDL; C const arrays named *key* initialised
with literal bytes. Mask-ROM/metal-layer contents are recoverable by
IC imaging. Checked here: verilog, vhdl, c, cpp.

## Reported

```
localparam [127:0] ROOT_KEY = 128'h2b7e151628aed2a6abf7158809cf4f3c;
```

## Not reported

```
wire [127:0] root_key = otp_root_key;
```

## Suppress it

Put `rkanary: ignore RC8026` in a comment on the line, or on the line above.

