# RC8036: Missing Source Identifier in Entity Transactions on a System-On-Chip (SOC)

- **Rule:** `RC8036`
- **Slug:** `hdl-no-source-id`
- **CWE:** CWE-1302
- **Severity:** warning
- **Precision:** low
- **Languages:** verilog

## What it reports

Access-control/firewall module whose port list carries address and
write-enable but no source identifier (sai|*_id|prot|user) input, or
bus structs/interfaces used by such modules lacking an ID field.
Checked here: verilog.

## Reported

```
module fw(input [31:0] addr, input we, output ok);
endmodule
```

## Not reported

```
module fw(input [31:0] addr, input we, input [3:0] sai, output ok);
endmodule
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC8036` in a comment on the line, or on the line above.

