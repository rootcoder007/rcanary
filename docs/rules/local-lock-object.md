# RC5134: Incorrect Synchronization

- **Rule:** `RC5134`
- **Slug:** `local-lock-object`
- **CWE:** CWE-821
- **Severity:** warning
- **Precision:** medium
- **Languages:** cpp, java, python

## What it reports

synchronization that cannot work: mutex/Lock object declared local to
the function (new per call), same variable guarded by different
mutexes, double-checked locking on non-atomic flag, ignored
pthread_mutex_lock return Checked here: cpp, java, python.

## Reported

```
void f(){ std::mutex m; std::lock_guard<std::mutex> g(m); counter++; }
```

## Not reported

```
static std::mutex m; void f(){ std::lock_guard<std::mutex> g(m); counter++; }
```

## Suppress it

Put `rkanary: ignore RC5134` in a comment on the line, or on the line above.

