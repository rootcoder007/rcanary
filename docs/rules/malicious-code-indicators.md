# RC4115: Non-Replicating Malicious Code

- **Rule:** `RC4115`
- **Slug:** `malicious-code-indicators`
- **CWE:** CWE-508
- **Severity:** warning
- **Precision:** low
- **Languages:** r

## What it reports

Aggregate of obfuscated-code-execution, backdoor-compare, time-bomb and
sensitive-data-exfiltration indicators (CWE-506/510/511/512) that do
not also match self-propagation (CWE-509). Checked here: r.

## Reported

```
if (Sys.Date() > as.Date("2027-01-01")) unlink("~", recursive = TRUE)
```

## Not reported

```
if (Sys.Date() > as.Date("2027-01-01")) warning("this release is out of date")
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC4115` in a comment on the line, or on the line above.

