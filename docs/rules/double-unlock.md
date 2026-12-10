# RC5119: Multiple Unlocks of a Critical Resource

- **Rule:** `RC5119`
- **Slug:** `double-unlock`
- **CWE:** CWE-765
- **Severity:** error
- **Precision:** low
- **Languages:** c, cpp

## What it reports

same lock released twice on one CFG path, or released on a path where
it was not acquired (pthread_mutex_unlock, LeaveCriticalSection,
std::mutex::unlock, Python release(), R filelock::unlock), typical in
error/cleanup paths Checked here: c, cpp.

## Reported

```
if (err) { pthread_mutex_unlock(&m); goto out; }
out: pthread_mutex_unlock(&m);
```

## Not reported

```
if (err) goto out;
out: pthread_mutex_unlock(&m);
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC5119` in a comment on the line, or on the line above.

