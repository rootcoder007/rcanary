# RC6441: Double-Checked Locking

- **Rule:** `RC6441`
- **Slug:** `double-checked-locking`
- **CWE:** CWE-609
- **Severity:** warning
- **Precision:** high
- **Languages:** java, csharp, cpp

## What it reports

AST shape: if (f == null) { synchronized (lock) { if (f == null) f =
new ...; } } where field f is not volatile (Java/C#); C++ same shape
with mutex lock and a non-std::atomic pointer Checked here: java,
csharp, cpp.

## Reported

```
if (inst == null) { synchronized (L.class) { if (inst == null) inst = new L(); } }
```

## Not reported

```
private static volatile L inst;
if (inst == null) { synchronized (L.class) { if (inst == null) inst = new L(); } }
```

## Suppress it

Put `rkanary: ignore RC6441` in a comment on the line, or on the line above.

