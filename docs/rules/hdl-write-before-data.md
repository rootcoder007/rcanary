# RC8085: Improper Request Propagation before Data Reception in Write Transactions in a Bus Architecture

- **Rule:** `RC8085`
- **Slug:** `hdl-write-before-data`
- **CWE:** CWE-1476
- **Severity:** warning
- **Precision:** low
- **Languages:** verilog

## What it reports

AXI/AHB slave write path asserting bvalid/hready or committing storage
on aw/address handshake without a completed write-data handshake
(wvalid && wready / data phase), or forwarding a request downstream
before data arrives. Checked here: verilog.

## Reported

```
if (awvalid && awready) begin mem[awaddr] <= wdata; bvalid <= 1; end
```

## Not reported

```
if (awvalid && awready && wvalid && wready) begin mem[awaddr] <= wdata; bvalid <= 1; end
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC8085` in a comment on the line, or on the line above.

