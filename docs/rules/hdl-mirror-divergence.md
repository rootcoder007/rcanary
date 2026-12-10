# RC8064: Mirrored Regions with Different Values

- **Rule:** `RC8064`
- **Slug:** `hdl-mirror-divergence`
- **CWE:** CWE-1251
- **Severity:** note
- **Precision:** low
- **Languages:** verilog

## What it reports

Registers declared as mirrors/shadows (names *_mirror, *_shadow,
*_copy) whose write conditions differ from the primary (separate
always blocks, missing write enable or reset), so copies can diverge.
Checked here: verilog.

## Reported

```
if (we_a) cfg <= wdata; if (we_b) cfg_mirror <= wdata;
```

## Not reported

```
if (we_a) begin cfg <= wdata; cfg_mirror <= wdata; end
```

## Suppress it

Put `rcanary: ignore RC8064` in a comment on the line, or on the line above.

