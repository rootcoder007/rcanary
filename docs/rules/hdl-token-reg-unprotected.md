# RC8067: Improper Restriction of Security Token Assignment

- **Rule:** `RC8067`
- **Slug:** `hdl-token-reg-unprotected`
- **CWE:** CWE-1259
- **Severity:** error
- **Precision:** medium
- **Languages:** verilog

## What it reports

Security token/SAI/policy registers (*sai*, *token*, *policy*, *wac*,
*rac*) assigned from bus write data in a write path whose enable does
not compare the requester's own SAI against a trusted value. Checked
here: verilog.

## Reported

```
if (we && addr == ADDR_SAI) dma_sai <= wdata;
```

## Not reported

```
if (we && addr == ADDR_SAI && req_sai == TRUSTED_SAI) dma_sai <= wdata;
```

## Suppress it

Put `rcanary: ignore RC8067` in a comment on the line, or on the line above.

