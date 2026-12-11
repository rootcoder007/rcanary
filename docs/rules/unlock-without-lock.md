# RC5140: Unlock of a Resource that is not Locked

- **Rule:** `RC5140`
- **Slug:** `unlock-without-lock`
- **CWE:** CWE-832
- **Severity:** error
- **Precision:** low
- **Languages:** c, cpp

## What it reports

pthread_mutex_unlock/LeaveCriticalSection/ReleaseMutex/m.unlock()
reachable on a CFG path with no dominating lock of the same mutex
(error-path goto before lock, double unlock) Checked here: c, cpp.

## Reported

```
if (err) goto out; pthread_mutex_lock(&m); n++;
out: pthread_mutex_unlock(&m);
```

## Not reported

```
pthread_mutex_lock(&m); if (err) goto out; n++;
out: pthread_mutex_unlock(&m);
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC5140` in a comment on the line, or on the line above.

