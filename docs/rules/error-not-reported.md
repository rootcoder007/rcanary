# RC6803: Missing Report of Error Condition

- **Rule:** `RC6803`
- **Slug:** `error-not-reported`
- **CWE:** CWE-392
- **Severity:** warning
- **Precision:** medium
- **Languages:** go, python, java

## What it reports

Error swallowed and success returned: Go `if err != nil { return
<value>, nil }` or `return nil` from a func returning error; Python
except/except Exception: returning None/True/0/[] without raise or
logging; Java catch returning null/true/0 without log or rethrow; JS
catch {} returning undefined/default; R tryCatch(error = function(e)
<default value>) in a function whose result is used as success Checked
here: go, python, java.

## Reported

```
if err != nil { return cfg, nil }
```

## Not reported

```
if err != nil { return cfg, fmt.Errorf("load: %w", err) }
```

## Suppress it

Put `rcanary: ignore RC6803` in a comment on the line, or on the line above.

