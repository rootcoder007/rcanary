# RC8030: Incorrect Decoding of Security Identifiers

- **Rule:** `RC8030`
- **Slug:** `hdl-id-decode-default-allow`
- **CWE:** CWE-1290
- **Severity:** error
- **Precision:** medium
- **Languages:** verilog

## What it reports

Case/decode on bus ID signals (*sai*|*src_id*|*master_id*|*agent*)
whose default or catch-all branch grants access (allow/grant/priv <=
1) or maps to a trusted ID. Checked here: verilog.

## Reported

```
case (sai) CPU: ok=1; default: ok=1; endcase
```

## Not reported

```
case (sai) CPU: ok=1; default: ok=0; endcase
```

## Suppress it

Put `rkanary: ignore RC8030` in a comment on the line, or on the line above.

