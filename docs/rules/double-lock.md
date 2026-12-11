# RC5118: Multiple Locks of a Critical Resource

- **Rule:** `RC5118`
- **Slug:** `double-lock`
- **CWE:** CWE-764
- **Severity:** error
- **Precision:** low
- **Languages:** c, cpp

## What it reports

same non-recursive lock acquired twice on one CFG path without an
intervening release (pthread_mutex_lock, std::mutex::lock,
EnterCriticalSection on non-recursive use, Python
threading.Lock().acquire, R filelock::lock on the same path),
including direct calls to a function that locks the same mutex while
holding it Checked here: c, cpp.

## Reported

```
pthread_mutex_lock(&m); count++; pthread_mutex_lock(&m);
```

## Not reported

```
pthread_mutex_lock(&m); count++; pthread_mutex_unlock(&m);
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC5118` in a comment on the line, or on the line above.

