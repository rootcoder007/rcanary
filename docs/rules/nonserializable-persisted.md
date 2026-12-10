# RC6437: J2EE Framework: Saving Unserializable Objects to Disk

- **Rule:** `RC6437`
- **Slug:** `nonserializable-persisted`
- **CWE:** CWE-594
- **Severity:** warning
- **Precision:** low
- **Languages:** java

## What it reports

Entity/@Stateful/session-scoped beans and HttpSession attributes whose
fields (non-transient) have in-repo types not implementing
Serializable; ObjectOutputStream.writeObject on such types. Checked
here: java.

## Reported

```
@Stateful class Cart implements Serializable { private Conn c; }
class Conn {}
```

## Not reported

```
@Stateful class Cart implements Serializable { private transient Conn c; }
class Conn {}
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC6437` in a comment on the line, or on the line above.

