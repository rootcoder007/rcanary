# RC6452: Incorrect Use of Autoboxing and Unboxing for Performance Critical Operations

- **Rule:** `RC6452`
- **Slug:** `autoboxing-in-loop`
- **CWE:** CWE-1235
- **Severity:** note
- **Precision:** medium
- **Languages:** java

## What it reports

boxed numeric types (Integer, Long, Double, object) used as loop
accumulators or arithmetic operands inside loops; collections of boxed
types indexed in hot loops Checked here: java.

## Reported

```
Long sum = 0L; for (long v : a) sum += v;
```

## Not reported

```
long sum = 0L; for (long v : a) sum += v;
```

## Suppress it

Put `rkanary: ignore RC6452` in a comment on the line, or on the line above.

