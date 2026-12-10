# RC4177: Insufficient Logging

- **Rule:** `RC4177`
- **Slug:** `unlogged-security-failure`
- **CWE:** CWE-778
- **Severity:** note
- **Precision:** low
- **Languages:** r, python, javascript, typescript, java

## What it reports

error handler that swallows a failure with no log call:
tryCatch(error=function(e) NULL), try(silent=TRUE) result unchecked,
except: pass, empty catch {}; plumber/Flask auth-failure branch
returning 401/403 with no logger/message call Checked here: r, python,
javascript, typescript, java.

## Reported

```
tryCatch(auth(x), error = function(e) NULL)
```

## Not reported

```
tryCatch(auth(x), error = function(e) { logger::log_warn("auth failed: {conditionMessage(e)}"); NULL })
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC4177` in a comment on the line, or on the line above.

