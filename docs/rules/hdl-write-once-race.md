# RC8057: Race Condition for Write-Once Attributes

- **Rule:** `RC8057`
- **Slug:** `hdl-write-once-race`
- **CWE:** CWE-1223
- **Severity:** warning
- **Precision:** low
- **Languages:** verilog

## What it reports

Write-once (sticky) register set by first write whose write enable does
not check requester identity/SAI, so any agent can win the race before
trusted firmware; flag `if (we && !written) reg <= wdata` without
*sai*/*prot* in the condition. Checked here: verilog.

## Reported

```
if (we && !wo_done) begin cfg <= wdata; wo_done <= 1; end
```

## Not reported

```
if (we && !wo_done && req_sai == FW_SAI) begin cfg <= wdata; wo_done <= 1; end
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC8057` in a comment on the line, or on the line above.

