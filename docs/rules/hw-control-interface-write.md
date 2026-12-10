# RC8015: Improper Restriction of Software Interfaces to Hardware Features

- **Rule:** `RC8015`
- **Slug:** `hw-control-interface-write`
- **CWE:** CWE-1256
- **Severity:** warning
- **Precision:** low
- **Languages:** c, cpp, r, bash

## What it reports

Writes to hardware-control interfaces without a privilege/lock check:
open/fopen/writeLines/file() on /dev/cpu/*/msr, /dev/mem,
/sys/class/powercap/*, /sys/devices/system/cpu/*/cpufreq/*,
wrmsr()/ioperm()/iopl(); HDL: clock/voltage/power-control register
written from bus wdata with no lock or privilege term in the write
condition. Checked here: c, cpp, r, bash.

## Reported

```
fd = open("/dev/cpu/0/msr", O_RDWR);
```

## Not reported

```
fd = open("/var/lib/app/state", O_RDWR);
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC8015` in a comment on the line, or on the line above.

