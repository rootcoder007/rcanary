# RC5100: Improper Locking

- **Rule:** `RC5100`
- **Slug:** `lock-not-released`
- **CWE:** CWE-667
- **Severity:** error
- **Precision:** medium
- **Languages:** c, cpp, java, python

## What it reports

lock acquired (pthread_mutex_lock, EnterCriticalSection,
std::mutex::lock, Java lock.lock(), Python acquire(), R
filelock::lock) with some CFG path to function exit (early return,
Rf_error longjmp, exception) that lacks the matching unlock; recommend
RAII lock_guard/try-finally/on.exit(filelock::unlock(l)) Checked here:
c, cpp, java, python.

## Reported

```
pthread_mutex_lock(&m); if (bad) return -1; pthread_mutex_unlock(&m);
```

## Not reported

```
pthread_mutex_lock(&m); int r = bad ? -1 : work(); pthread_mutex_unlock(&m); return r;
```

## Suppress it

Put `rcanary: ignore RC5100` in a comment on the line, or on the line above.

