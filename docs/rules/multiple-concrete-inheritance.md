# RC6814: Multiple Inheritance from Concrete Classes

- **Rule:** `RC6814`
- **Slug:** `multiple-concrete-inheritance`
- **CWE:** CWE-1055
- **Severity:** note
- **Precision:** low
- **Languages:** cpp, python

## What it reports

class with more than one base whose definition is concrete (C++: base
has no pure virtual function; Python: base not
ABC/Protocol/mixin-only) Checked here: cpp, python.

## Reported

```
class D : public Socket, public Logger { };
```

## Not reported

```
class D : public Socket { Logger log; };
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC6814` in a comment on the line, or on the line above.

