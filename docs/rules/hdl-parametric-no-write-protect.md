# RC8077: Missing Write Protection for Parametric Data Values

- **Rule:** `RC8077`
- **Slug:** `hdl-parametric-no-write-protect`
- **CWE:** CWE-1314
- **Severity:** warning
- **Precision:** medium
- **Languages:** verilog

## What it reports

Sensor parametric registers (*thresh*, *trim*, *calib*, *limit*,
*temp_max*) writable from the bus without a lock/SAI condition.
Checked here: verilog.

## Reported

```
if (we && addr == THR) temp_thresh <= wdata;
```

## Not reported

```
if (we && addr == THR && !thr_lock) temp_thresh <= wdata;
```

## Suppress it

Put `rkanary: ignore RC8077` in a comment on the line, or on the line above.

