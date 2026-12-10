# RC6432: Object Model Violation: Just One of Equals and Hashcode Defined

- **Rule:** `RC6432`
- **Slug:** `equals-without-hashcode`
- **CWE:** CWE-581, CWE-1097
- **Severity:** warning
- **Precision:** high
- **Languages:** java, csharp, python

## What it reports

Class that overrides equals(Object) but not hashCode() or vice versa
(C#: Equals/GetHashCode; Python: __hash__ = explicit with no __eq__ or
__eq__ with explicit __hash__ returning id()). Checked here: java,
csharp, python.

## Reported

```
class P { public boolean equals(Object o) { return true; } }
```

## Not reported

```
class P { public boolean equals(Object o) { return true; } public int hashCode() { return 1; } }
```

## Suppress it

Put `rcanary: ignore RC6432` in a comment on the line, or on the line above.

