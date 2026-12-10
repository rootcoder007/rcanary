# RC6418: Serializable Class Containing Sensitive Data

- **Rule:** `RC6418`
- **Slug:** `serializable-sensitive-field`
- **CWE:** CWE-499
- **Severity:** warning
- **Precision:** medium
- **Languages:** java, csharp

## What it reports

Class implementing Serializable/[Serializable] with non-transient
fields named password|secret|key|token|pin|credential and no
writeObject() throwing NotSerializableException. Checked here: java,
csharp.

## Reported

```
class User implements Serializable { private String password; }
```

## Not reported

```
class User implements Serializable { private transient String password; }
```

## Suppress it

Put `rcanary: ignore RC6418` in a comment on the line, or on the line above.

