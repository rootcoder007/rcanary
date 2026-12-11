# RC8071: Device Unlock Credential Sharing

- **Rule:** `RC8071`
- **Slug:** `hdl-shared-unlock-credential`
- **CWE:** CWE-1273
- **Severity:** error
- **Precision:** medium
- **Languages:** verilog, c, cpp

## What it reports

Debug/lifecycle unlock credential as a literal constant
(localparam/parameter/`define/const named *unlock*, *dbg_key*,
*lc_token*, *jtag_pw*) compared against input, i.e. same credential on
every device. Checked here: verilog, c, cpp.

## Reported

```
localparam logic [127:0] DBG_UNLOCK = 128'hDEADBEEFDEADBEEFDEADBEEFDEADBEEF;
```

## Not reported

```
wire [127:0] dbg_unlock = otp_dbg_unlock_hash;
```

## Suppress it

Put `rkanary: ignore RC8071` in a comment on the line, or on the line above.

