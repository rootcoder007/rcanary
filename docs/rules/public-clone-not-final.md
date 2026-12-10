# RC6412: Public cloneable() Method Without Final

- **Rule:** `RC6412`
- **Slug:** `public-clone-not-final`
- **CWE:** CWE-491
- **Severity:** note
- **Precision:** high
- **Languages:** java

## What it reports

Class (not final) implementing Cloneable that declares a public clone()
method not marked final. Checked here: java.

## Reported

```
public class Acct implements Cloneable { public Object clone() { return null; } }
```

## Not reported

```
public final class Acct implements Cloneable { public final Object clone() { return null; } }
```

## Suppress it

Put `rcanary: ignore RC6412` in a comment on the line, or on the line above.

