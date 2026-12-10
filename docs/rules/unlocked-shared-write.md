# RC6804: Improper Resource Locking

- **Rule:** `RC6804`
- **Slug:** `unlocked-shared-write`
- **CWE:** CWE-413
- **Severity:** warning
- **Precision:** medium
- **Languages:** go, python

## What it reports

Shared mutable state written from concurrent code without a lock: Go
`go func(){...}` or handler funcs writing to a package-level
map/slice/counter without sync.Mutex/RWMutex/atomic/sync.Map in scope;
Python threading.Thread target or ThreadPoolExecutor job assigning to
a global/module attribute without a Lock context; Java field written
in Runnable/run() without synchronized/Atomic*/volatile; C++
std::thread lambda capturing by reference and writing without
std::mutex/atomic; C pthread start routine writing a static/global
without pthread_mutex_lock Checked here: go, python.

## Reported

```
go func() { counts[k]++ }()
```

## Not reported

```
go func() { mu.Lock(); counts[k]++; mu.Unlock() }()
var mu sync.Mutex
```

## Suppress it

Put `rcanary: ignore RC6804` in a comment on the line, or on the line above.

