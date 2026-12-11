# RC8053: Power-On of Untrusted Execution Core Before Enabling Fabric Access Control

- **Rule:** `RC8053`
- **Slug:** `hdl-core-before-fabric-acl`
- **CWE:** CWE-1193
- **Severity:** warning
- **Precision:** low
- **Languages:** verilog

## What it reports

Reset/power sequencer: deassertion of an untrusted core/IP reset
(*core_rst*, *cpu_rst_n*, *pwr_en*) not data-dependent on a fabric
access-control ready/locked signal (*fabric_acl*, *fw_ready*,
*acl_locked*, *rot_done*). Checked here: verilog.

## Reported

```
assign cpu1_rst_n = por_n;
```

## Not reported

```
assign cpu1_rst_n = por_n & acl_locked;
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC8053` in a comment on the line, or on the line above.

