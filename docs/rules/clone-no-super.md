# RC6431: clone() Method Without super.clone()

- **Rule:** `RC6431`
- **Slug:** `clone-no-super`
- **CWE:** CWE-580
- **Severity:** warning
- **Precision:** high
- **Languages:** java

## What it reports

clone() override in a non-final class whose body creates the object
with new instead of calling super.clone(). Checked here: java.

## Reported

```
public Object clone() { return new Acct(id); }
```

## Not reported

```
public Object clone() throws CloneNotSupportedException { return super.clone(); }
```

## Suppress it

Put `rkanary: ignore RC6431` in a comment on the line, or on the line above.

