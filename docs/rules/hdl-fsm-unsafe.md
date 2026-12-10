# RC8063: Improper Finite State Machines (FSMs) in Hardware Logic

- **Rule:** `RC8063`
- **Slug:** `hdl-fsm-unsafe`
- **CWE:** CWE-1245
- **Severity:** warning
- **Precision:** medium
- **Languages:** verilog

## What it reports

FSM case on a state register without a default branch, default that
does not return to a safe/reset state, state encoding with unreachable
codes and no default, or next-state assigned from external input
without legal-state check. Checked here: verilog.

## Reported

```
case (state) IDLE: state <= RUN; RUN: state <= IDLE; endcase
```

## Not reported

```
case (state) IDLE: state <= RUN; RUN: state <= IDLE; default: state <= IDLE; endcase
```

## Suppress it

Put `rcanary: ignore RC8063` in a comment on the line, or on the line above.

