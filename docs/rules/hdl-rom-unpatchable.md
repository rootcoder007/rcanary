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

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC8076` in a comment on the line, or on the line above.

