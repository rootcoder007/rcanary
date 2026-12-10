# RC8058: Improper Restriction of Write-Once Bit Fields

- **Rule:** `RC8058`
- **Slug:** `hdl-write-once-clearable`
- **CWE:** CWE-1224
- **Severity:** error
- **Precision:** medium
- **Languages:** verilog

## What it reports

Lock/write-once/sticky bits (names *lock*, *_wo*, *sticky*, *fuse*)
assigned directly from write data (can be cleared) instead of OR-set,
or writable when already set. Checked here: verilog.

## Reported

```
if (we) lock <= wdata[0];
```

## Not reported

```
if (we) lock <= lock | wdata[0];
```

## Suppress it

Put `rcanary: ignore RC8058` in a comment on the line, or on the line above.

