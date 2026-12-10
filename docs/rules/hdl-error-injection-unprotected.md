# RC8046: Unauthorized Error Injection Can Degrade Hardware Redundancy

- **Rule:** `RC8046`
- **Slug:** `hdl-error-injection-unprotected`
- **CWE:** CWE-1334
- **Severity:** warning
- **Precision:** medium
- **Languages:** verilog

## What it reports

Error-injection controls (err_inj|inject_*|ecc_inject|fault_inj)
writable from bus without privilege/lock term, or not tied off in
production configuration. Checked here: verilog.

## Reported

```
if (we && addr==INJ) ecc_inject <= wdata;
```

## Not reported

```
if (we && addr==INJ && priv_ok) ecc_inject <= wdata;
```

## Suppress it

Put `rcanary: ignore RC8046` in a comment on the line, or on the line above.

