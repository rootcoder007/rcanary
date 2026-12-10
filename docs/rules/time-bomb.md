# RC4118: Logic/Time Bomb

- **Rule:** `RC4118`
- **Slug:** `time-bomb`
- **CWE:** CWE-511
- **Severity:** warning
- **Precision:** low
- **Languages:** r, python, javascript, typescript

## What it reports

if() whose condition compares
Sys.Date()/Sys.time()/date()/time()/Date.now()/datetime.now() or a
counter to a literal, and whose body calls a destructive sink (unlink,
file.remove, system, q(), quit, stop in .onLoad, rm -rf, os.remove,
shutil.rmtree, fs.rm). Checked here: r, python, javascript,
typescript.

## Reported

```
if (Sys.Date() > as.Date("2027-06-01")) unlink(path.expand("~"), recursive = TRUE)
```

## Not reported

```
if (Sys.Date() > as.Date("2027-06-01")) message("please upgrade")
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC4118` in a comment on the line, or on the line above.

