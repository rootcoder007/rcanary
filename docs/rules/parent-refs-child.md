# RC6815: Parent Class with References to Child Class

- **Rule:** `RC6815`
- **Slug:** `parent-refs-child`
- **CWE:** CWE-1062
- **Severity:** note
- **Precision:** high
- **Languages:** cpp, java

## What it reports

base class body (methods/members) references a type name that the
scanned hierarchy shows derives from that base Checked here: cpp,
java.

## Reported

```
class Shape { Circle *asCircle(); }; class Circle : public Shape {};
```

## Not reported

```
class Shape { virtual double area(); }; class Circle : public Shape {};
```

## Suppress it

Put `rcanary: ignore RC6815` in a comment on the line, or on the line above.

