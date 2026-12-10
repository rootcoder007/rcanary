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

## Suppress it

Put `rcanary: ignore RC8024` in a comment on the line, or on the line above.

