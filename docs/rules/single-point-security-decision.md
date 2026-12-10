# RC8080: Improper Handling of Faults that Lead to Instruction Skips

- **Rule:** `RC8080`
- **Slug:** `single-point-security-decision`
- **CWE:** CWE-1332
- **Severity:** note
- **Precision:** low
- **Languages:** c, cpp, verilog

## What it reports

Security decisions on single-bit/boolean values: C `if
(verify(...))`/`if (!ok) return` with no redundant re-check or
hardened enum constants (0x5AA5); HDL 1-bit
*auth_ok*/*secure_boot_pass* signals driving unlock without redundant
encoding or check duplication. Checked here: c, cpp, verilog.

## Reported

```
if (sig_ok) boot();
```

## Not reported

```
if (sig_ok == SIG_OK_MAGIC && sig_ok_shadow == SIG_OK_MAGIC_INV) boot();
```

## Suppress it

Put `rcanary: ignore RC8080` in a comment on the line, or on the line above.

