# RC8018: Improper Access Control for Register Interface

- **Rule:** `RC8018`
- **Slug:** `hdl-reg-write-no-access-check`
- **CWE:** CWE-1262
- **Severity:** warning
- **Precision:** medium
- **Languages:** verilog

## What it reports

Register write decode (if (we && addr == X) reg <= wdata) for registers
named lock|key|sec*|policy|cfg_* whose write condition has no
privilege/lock/sai term. Checked here: verilog.

## Reported

```
if (we && addr==LOCK_A) lock <= wdata;
```

## Not reported

```
if (we && addr==LOCK_A && priv_ok) lock <= wdata;
```

## Suppress it

Put `rkanary: ignore RC8018` in a comment on the line, or on the line above.

