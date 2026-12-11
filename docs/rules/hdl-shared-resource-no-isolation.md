# RC8050: Improper Isolation of Shared Resources on System-on-a-Chip (SoC)

- **Rule:** `RC8050`
- **Slug:** `hdl-shared-resource-no-isolation`
- **CWE:** CWE-1189
- **Severity:** warning
- **Precision:** low
- **Languages:** verilog

## What it reports

Shared memory/peripheral decoder: case/if on address selecting a region
shared by multiple bus masters where neither the select nor the grant
expression references a security attribute signal (*prot*, *sai*,
*secure*, *ns*, *privilege*, *master_id*). Checked here: verilog.

## Reported

```
assign sel_shmem = (haddr[31:16] == 16'h4000);
```

## Not reported

```
assign sel_shmem = (haddr[31:16] == 16'h4000) && hprot_secure;
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC8050` in a comment on the line, or on the line above.

