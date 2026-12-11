# RC6436: Explicit Call to Finalize()

- **Rule:** `RC6436`
- **Slug:** `explicit-finalize`
- **CWE:** CWE-586
- **Severity:** warning
- **Precision:** high
- **Languages:** java

## What it reports

Java: call to .finalize() outside a finalize() method (super.finalize()
inside finalize is fine). R: direct call of a function registered with
reg.finalizer() from normal code paths (finaliser run twice). Checked
here: java.

## Reported

```
conn.finalize();
```

## Not reported

```
conn.close();
```

## Suppress it

Put `rkanary: ignore RC6436` in a comment on the line, or on the line above.

