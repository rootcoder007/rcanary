# RC6434: finalize() Method Declared Public

- **Rule:** `RC6434`
- **Slug:** `public-finalize`
- **CWE:** CWE-583
- **Severity:** note
- **Precision:** high
- **Languages:** java

## What it reports

Method declaration `public void finalize()`. Checked here: java.

## Reported

```
public void finalize() { close(); }
```

## Not reported

```
protected void finalize() throws Throwable { super.finalize(); }
```

## Suppress it

Put `rcanary: ignore RC6434` in a comment on the line, or on the line above.

