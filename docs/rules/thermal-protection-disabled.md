# RC8047: Improper Protections Against Hardware Overheating

- **Rule:** `RC8047`
- **Slug:** `thermal-protection-disabled`
- **CWE:** CWE-1338
- **Severity:** warning
- **Precision:** low
- **Languages:** bash, c, cpp

## What it reports

Thermal protection disabled or unused: writes of disabled/0 to
/sys/class/thermal/*/mode or trip points; HDL thermal alarm signal
(therm_*|overtemp|tsensor_alarm) declared/input but never used to
drive shutdown/throttle logic. Checked here: bash, c, cpp.

## Reported

```
echo disabled > /sys/class/thermal/thermal_zone0/mode
```

## Not reported

```
cat /sys/class/thermal/thermal_zone0/temp
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC8047` in a comment on the line, or on the line above.

