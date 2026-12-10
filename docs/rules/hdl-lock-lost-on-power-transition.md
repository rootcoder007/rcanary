# RC8005: Improper Lock Behavior After Power State Transition

- **Rule:** `RC8005`
- **Slug:** `hdl-lock-lost-on-power-transition`
- **CWE:** CWE-1232
- **Severity:** error
- **Precision:** low
- **Languages:** verilog

## What it reports

lock register assigned 0 in a branch conditioned on
power-state/sleep/wake/retention signals rather than only on power-on
reset; or lock register in a non-retention power domain (UPF) whose
protected registers are retained Checked here: verilog.

## Reported

```
if (wake_from_sleep) lock <= 1'b0;
```

## Not reported

```
if (!rst_n) lock <= 1'b0;
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC8005` in a comment on the line, or on the line above.

