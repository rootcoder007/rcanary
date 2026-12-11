# RC6447: Creation of Class Instance within a Static Code Block

- **Rule:** `RC6447`
- **Slug:** `static-block-instantiation`
- **CWE:** CWE-1063
- **Severity:** note
- **Precision:** high
- **Languages:** java

## What it reports

Java: `static { ... new X(...) ... }` initializer block; C++:
namespace-scope object of class type with non-trivial constructor
(static initialisation order) Checked here: java.

## Reported

```
static { cache = new HashMap<>(); conn = new Conn(); }
```

## Not reported

```
private static Conn conn() { return new Conn(); }
```

## Suppress it

Put `rkanary: ignore RC6447` in a comment on the line, or on the line above.

