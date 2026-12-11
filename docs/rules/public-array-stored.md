# RC6416: Public Data Assigned to Private Array-Typed Field

- **Rule:** `RC6416`
- **Slug:** `public-array-stored`
- **CWE:** CWE-496
- **Severity:** note
- **Precision:** medium
- **Languages:** java, csharp

## What it reports

public method or constructor assigning a parameter directly to a
private array/collection field (this.arr = param;) without
clone()/copy. Checked here: java, csharp.

## Reported

```
public void setRoles(String[] r) { this.roles = r; }
```

## Not reported

```
public void setRoles(String[] r) { this.roles = r.clone(); }
```

## Suppress it

Put `rkanary: ignore RC6416` in a comment on the line, or on the line above.

