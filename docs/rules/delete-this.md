# RC6817: Class Instance Self Destruction Control Element

- **Rule:** `RC6817`
- **Slug:** `delete-this`
- **CWE:** CWE-1082
- **Severity:** warning
- **Precision:** high
- **Languages:** cpp

## What it reports

`delete this` statement in a member function Checked here: cpp.

## Reported

```
void Obj::release() { delete this; }
```

## Not reported

```
void Obj::release() { refcount--; }
```

## Suppress it

Put `rkanary: ignore RC6817` in a comment on the line, or on the line above.

