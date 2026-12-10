# RC6415: Private Data Structure Returned From A Public Method

- **Rule:** `RC6415`
- **Slug:** `private-collection-returned`
- **CWE:** CWE-495
- **Severity:** note
- **Precision:** medium
- **Languages:** java, csharp

## What it reports

public method whose return statement is a bare private array/collection
field (return this.items; / return items_;) with no clone(), copy,
Collections.unmodifiable*, List.copyOf, or const& return. Checked
here: java, csharp.

## Reported

```
public String[] getRoles() { return roles; }
```

## Not reported

```
public String[] getRoles() { return roles.clone(); }
```

## Suppress it

Put `rcanary: ignore RC6415` in a comment on the line, or on the line above.

