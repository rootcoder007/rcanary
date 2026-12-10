# RC8033: Missing Protection Mechanism for Alternate Hardware Interface

- **Rule:** `RC8033`
- **Slug:** `hdl-unprotected-alternate-write`
- **CWE:** CWE-1299
- **Severity:** error
- **Precision:** medium
- **Languages:** verilog

## What it reports

Register assigned in more than one write branch (main bus,
shadow/mirror/test/jtag/dma path) where at least one branch's
condition includes a lock/priv term and another does not. Checked
here: verilog.

## Reported

```
if (jtag_we) key_lock <= jtag_wdata;
```

## Not reported

```
if (jtag_we && !key_lock) key_lock <= jtag_wdata;
```

## Suppress it

Put `rcanary: ignore RC8033` in a comment on the line, or on the line above.

