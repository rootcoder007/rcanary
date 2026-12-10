# RC6417: Cloneable Class Containing Sensitive Information

- **Rule:** `RC6417`
- **Slug:** `cloneable-sensitive-class`
- **CWE:** CWE-498
- **Severity:** note
- **Precision:** medium
- **Languages:** java

## What it reports

Class implementing Cloneable (or inheriting a public clone) that has
fields named password|secret|key|token|pin|credential and no clone()
override throwing CloneNotSupportedException. Checked here: java.

## Reported

```
class Creds implements Cloneable { private char[] password; }
```

## Not reported

```
class Creds { private char[] password; }
```

## Suppress it

Put `rcanary: ignore RC6417` in a comment on the line, or on the line above.

