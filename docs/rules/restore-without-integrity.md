# RC8037: Improperly Preserved Integrity of Hardware Configuration State During a Power Save/Restore Operation

- **Rule:** `RC8037`
- **Slug:** `restore-without-integrity`
- **CWE:** CWE-1304
- **Severity:** warning
- **Precision:** low
- **Languages:** verilog

## What it reports

Restore of configuration from save/retention storage
(restore|resume|wake branch assigning cfg <= saved_* or memcpy from
save area) with no integrity compare (hash/MAC/crc check signal or
call) on the restored data. Checked here: verilog.

## Reported

```
if (resume) cfg <= retention_cfg;
```

## Not reported

```
if (resume && crc_ok) cfg <= retention_cfg;
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC8037` in a comment on the line, or on the line above.

