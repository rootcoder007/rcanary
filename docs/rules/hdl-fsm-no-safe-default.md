# RC8017: Improper Handling of Single Event Upsets

- **Rule:** `RC8017`
- **Slug:** `hdl-fsm-no-safe-default`
- **CWE:** CWE-1261
- **Severity:** note
- **Precision:** low
- **Languages:** verilog, vhdl

## What it reports

FSM case statements on state registers without a default branch to a
safe state, and security registers (lock|key|state of security FSM)
with no parity/ECC/TMR companion signal (*_parity|*_ecc|*_tmr).
Checked here: verilog, vhdl.

## Reported

```
case (state) IDLE: nxt = RUN; RUN: nxt = IDLE; endcase
```

## Not reported

```
case (state) IDLE: nxt = RUN; RUN: nxt = IDLE; default: nxt = IDLE; endcase
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC8017` in a comment on the line, or on the line above.

