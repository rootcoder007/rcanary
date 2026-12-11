# RC5153: Invokable Control Element in Multi-Thread Context with non-Final Static Storable or Member Element

- **Rule:** `RC5153`
- **Slug:** `thread-shared-mutable-static`
- **CWE:** CWE-1058
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

non-const static/global mutable variable read-modify-written inside a
function reachable from a thread entry (pthread_create/std::thread
target, OpenMP parallel region, RcppParallel Worker::operator(), Java
Runnable.run) without atomic type or lock held Checked here: c, cpp.

## Reported

```
static int hits; void *worker(void *p) { hits++; return NULL; }
```

## Not reported

```
static _Atomic int hits; void *worker(void *p) { atomic_fetch_add(&hits, 1); return NULL; }
```

## Suppress it

Put `rkanary: ignore RC5153` in a comment on the line, or on the line above.

