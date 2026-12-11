# RC6424: Call to Thread run() instead of start()

- **Rule:** `RC6424`
- **Slug:** `thread-run-not-start`
- **CWE:** CWE-572
- **Severity:** warning
- **Precision:** high
- **Languages:** java

## What it reports

.run() invoked on a variable or expression declared/constructed as
Thread (or subclass) outside that class's own run(). Checked here:
java.

## Reported

```
new Thread(task).run();
```

## Not reported

```
new Thread(task).start();
```

## Suppress it

Put `rkanary: ignore RC6424` in a comment on the line, or on the line above.

