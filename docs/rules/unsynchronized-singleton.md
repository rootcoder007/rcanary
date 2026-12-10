# RC6422: Use of Singleton Pattern Without Synchronization in a Multithreaded Context

- **Rule:** `RC6422`
- **Slug:** `unsynchronized-singleton`
- **CWE:** CWE-543, CWE-1096
- **Severity:** warning
- **Precision:** medium
- **Languages:** java, c, cpp

## What it reports

Java: static getInstance() with `if (instance == null) instance = new
X()` and neither synchronized method/block nor volatile+DCL nor holder
idiom. C/C++: function-local or file-static pointer lazily initialised
(if (!p) p = malloc/new) in a translation unit that uses
OpenMP/pthreads/RcppParallel/std::thread, without
pthread_once/std::call_once/atomic. Checked here: java, c, cpp.

## Reported

```
static Foo inst; public static Foo get() { if (inst == null) inst = new Foo(); return inst; }
```

## Not reported

```
static Foo inst; public static synchronized Foo get() { if (inst == null) inst = new Foo(); return inst; }
```

## Suppress it

Put `rcanary: ignore RC6422` in a comment on the line, or on the line above.

