# RC5063: Missing Lock Check

- **Rule:** `RC5063`
- **Slug:** `unchecked-lock-acquire`
- **CWE:** CWE-414
- **Severity:** warning
- **Precision:** high
- **Languages:** java, c, cpp, python

## What it reports

Lock acquisition result not checked:
pthread_mutex_lock/pthread_mutex_trylock/pthread_rwlock_*lock return
ignored; Java lock.tryLock() result ignored; Python
lock.acquire(blocking=False) or acquire(timeout=...) result ignored;
Go TryLock() result ignored; R filelock::lock(timeout=) result not
tested for NULL Checked here: java, c, cpp, python.

## Reported

```
lock.tryLock(); balance -= amt; lock.unlock();
```

## Not reported

```
if (lock.tryLock()) { try { balance -= amt; } finally { lock.unlock(); } }
```

## Suppress it

Put `rcanary: ignore RC5063` in a comment on the line, or on the line above.

