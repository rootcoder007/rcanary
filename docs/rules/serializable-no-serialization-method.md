# RC6449: Missing Serialization Control Element

- **Rule:** `RC6449`
- **Slug:** `serializable-no-serialization-method`
- **CWE:** CWE-1066
- **Severity:** note
- **Precision:** low
- **Languages:** java

## What it reports

class implementing Serializable (or [Serializable]) declaring transient
or custom-state fields but no writeObject/readObject (or
ISerializable/OnSerializing) and no serialVersionUID Checked here:
java.

## Reported

```
class S implements Serializable { transient Cache c; }
```

## Not reported

```
class S implements Serializable { private static final long serialVersionUID = 1L; transient Cache c; private void readObject(ObjectInputStream in) { } }
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC6449` in a comment on the line, or on the line above.

