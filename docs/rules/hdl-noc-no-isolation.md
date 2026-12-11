# RC8045: Improper Isolation of Shared Resources in Network On Chip (NoC)

- **Rule:** `RC8045`
- **Slug:** `hdl-noc-no-isolation`
- **CWE:** CWE-1331
- **Severity:** note
- **Precision:** low
- **Languages:** verilog

## What it reports

Network-on-chip router/arbiter with shared buffers or fixed-priority
arbitration (priority if/else chain on req bits) and no per-initiator
partition, credit limit or fairness counter. Checked here: verilog.

## Reported

```
if (req[0]) gnt=1; else if (req[1]) gnt=2;
```

## Not reported

```
if (req[rr_ptr]) gnt=rr_ptr; else if (req[~rr_ptr]) gnt=~rr_ptr;
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC8045` in a comment on the line, or on the line above.

