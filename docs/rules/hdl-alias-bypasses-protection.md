# RC8066: Improper Access Control Applied to Mirrored or Aliased Memory Regions

- **Rule:** `RC8066`
- **Slug:** `hdl-alias-bypasses-protection`
- **CWE:** CWE-1257
- **Severity:** warning
- **Precision:** low
- **Languages:** verilog

## What it reports

Address decoder selecting a target using a subset of address bits
(aliasing) while the protection/range check compares the full address
(or different bits), so aliases bypass the check. Checked here:
verilog.

## Reported

```
sel = (addr[15:12] == 4'h2); prot_hit = (addr[31:12] == 20'h40002);
```

## Not reported

```
sel = (addr[31:12] == 20'h40002); prot_hit = (addr[31:12] == 20'h40002);
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC8066` in a comment on the line, or on the line above.

