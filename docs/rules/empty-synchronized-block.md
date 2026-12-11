# RC6435: Empty Synchronized Block

- **Rule:** `RC6435`
- **Slug:** `empty-synchronized-block`
- **CWE:** CWE-585
- **Severity:** note
- **Precision:** high
- **Languages:** java, csharp, c, cpp

## What it reports

Java synchronized (x) { } with an empty body; C#: lock (x) { }; C/C++:
#pragma omp critical followed by an empty block, or
std::lock_guard/scoped_lock in an otherwise empty scope. Checked here:
java, csharp, c, cpp.

## Reported

```
synchronized (lock) { }
```

## Not reported

```
synchronized (lock) { count++; }
```

## Suppress it

Put `rkanary: ignore RC6435` in a comment on the line, or on the line above.

