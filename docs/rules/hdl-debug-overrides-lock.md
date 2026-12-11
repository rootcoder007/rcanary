# RC8007: Hardware Internal or Debug Modes Allow Override of Locks

- **Rule:** `RC8007`
- **Slug:** `hdl-debug-overrides-lock`
- **CWE:** CWE-1234
- **Severity:** error
- **Precision:** medium
- **Languages:** verilog, vhdl

## What it reports

write enable of a locked register whose condition ORs the lock check
with a debug/test/scan signal (debug_mode, dbg_*, scan_en, test_mode)
Checked here: verilog, vhdl.

## Reported

```
if (we && (!lock || debug_mode)) key <= wdata;
```

## Not reported

```
if (we && !lock) key <= wdata;
```

## Suppress it

Put `rkanary: ignore RC8007` in a comment on the line, or on the line above.

