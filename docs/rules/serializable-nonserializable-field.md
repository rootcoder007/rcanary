# RC6450: Serializable Data Element Containing non-Serializable Item Elements

- **Rule:** `RC6450`
- **Slug:** `serializable-nonserializable-field`
- **CWE:** CWE-1070
- **Severity:** warning
- **Precision:** medium
- **Languages:** java

## What it reports

class implementing Serializable with a non-transient field whose
declared type does not implement Serializable (type resolution over
scanned sources/JDK list) Checked here: java.

## Reported

```
class S implements Serializable { Thread t; }
```

## Not reported

```
class S implements Serializable { transient Thread t; }
```

## Suppress it

Put `rcanary: ignore RC6450` in a comment on the line, or on the line above.

