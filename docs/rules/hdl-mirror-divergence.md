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

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC8064` in a comment on the line, or on the line above.

