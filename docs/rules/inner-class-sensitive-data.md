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

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC6413` in a comment on the line, or on the line above.

