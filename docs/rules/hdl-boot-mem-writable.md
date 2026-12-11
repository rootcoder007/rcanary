# RC8024: Improper Access Control for Volatile Memory Containing Boot Code

- **Rule:** `RC8024`
- **Slug:** `hdl-boot-mem-writable`
- **CWE:** CWE-1274
- **Severity:** warning
- **Precision:** low
- **Languages:** verilog

## What it reports

Memory array or register file named boot*|bootcode|*_sram used for boot
code with a write port whose condition lacks a lock/boot_done/priv
term after boot. Checked here: verilog.

## Reported

```
if (we) boot_sram[addr] <= wdata;
```

## Not reported

```
if (we && !boot_done) boot_sram[addr] <= wdata;
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC8024` in a comment on the line, or on the line above.

