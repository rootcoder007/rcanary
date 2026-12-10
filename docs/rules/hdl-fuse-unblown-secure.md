# RC8012: Incorrect Selection of Fuse Values

- **Rule:** `RC8012`
- **Slug:** `hdl-fuse-unblown-secure`
- **CWE:** CWE-1253
- **Severity:** warning
- **Precision:** low
- **Languages:** verilog

## What it reports

Signal whose name matches fuse/otp/efuse drives a
secure-state/lock/debug-disable signal such that the unblown value (0)
selects the secure state: assign <secure|lock|dbg_dis>* = ~fuse* /
!fuse* / (fuse*==0). Checked here: verilog.

## Reported

```
assign secure_mode = ~fuse_blown;
```

## Not reported

```
assign secure_mode = fuse_blown;
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC8012` in a comment on the line, or on the line above.

