# RC8076: Missing Ability to Patch ROM Code

- **Rule:** `RC8076`
- **Slug:** `hdl-rom-unpatchable`
- **CWE:** CWE-1310
- **Severity:** note
- **Precision:** low
- **Languages:** verilog

## What it reports

ROM (array initialised by $readmemh/initial in a module named *rom* or
instantiated ROM macro) whose fetch path has no patch/override mux (no
*patch*, *remap*, *override* comparator on the address). Checked here:
verilog.

## Reported

```
assign instr = rom[pc];
```

## Not reported

```
assign instr = patch_hit ? patch_ram[patch_idx] : rom[pc];
```

## Suppress it

Put `rcanary: ignore RC8076` in a comment on the line, or on the line above.

