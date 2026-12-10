# RC6413: Use of Inner Class Containing Sensitive Data

- **Rule:** `RC6413`
- **Slug:** `inner-class-sensitive-data`
- **CWE:** CWE-492
- **Severity:** note
- **Precision:** low
- **Languages:** java

## What it reports

Non-static inner (or anonymous) class declared in a class that has
fields named password|secret|key|token|credential, where the inner
class reads those fields. Checked here: java.

## Reported

```
class Login { private String password; class Helper { String p() { return password; } } }
```

## Not reported

```
class Login { private String password; static class Helper { String p() { return ""; } } }
```

## Suppress it

Put `rcanary: ignore RC6413` in a comment on the line, or on the line above.

