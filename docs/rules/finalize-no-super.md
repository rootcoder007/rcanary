# RC6423: finalize() Method Without super.finalize()

- **Rule:** `RC6423`
- **Slug:** `finalize-no-super`
- **CWE:** CWE-568
- **Severity:** note
- **Precision:** high
- **Languages:** java

## What it reports

Method `protected void finalize()` override whose body does not call
super.finalize(). Checked here: java.

## Reported

```
protected void finalize() { close(); }
```

## Not reported

```
protected void finalize() throws Throwable { try { close(); } finally { super.finalize(); } }
```

## Suppress it

Put `rcanary: ignore RC6423` in a comment on the line, or on the line above.

