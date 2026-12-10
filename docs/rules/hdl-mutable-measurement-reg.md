# RC8029: Mutable Attestation or Measurement Reporting Data

- **Rule:** `RC8029`
- **Slug:** `hdl-mutable-measurement-reg`
- **CWE:** CWE-1283
- **Severity:** error
- **Precision:** medium
- **Languages:** verilog

## What it reports

Measurement/attestation registers (pcr*|measure*|attest*|boot_hash)
assigned directly from bus wdata instead of only via an extend
operation (hash(old || new)). Checked here: verilog.

## Reported

```
if (we && addr==PCR0) pcr0 <= wdata;
```

## Not reported

```
if (extend && addr==PCR0) pcr0 <= sha_out;
```

## Suppress it

Put `rcanary: ignore RC8029` in a comment on the line, or on the line above.

