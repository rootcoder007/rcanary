# RC6405: Passing Mutable Objects to an Untrusted Method

- **Rule:** `RC6405`
- **Slug:** `store-mutable-arg`
- **CWE:** CWE-374
- **Severity:** note
- **Precision:** medium
- **Languages:** java, csharp

## What it reports

Mutable argument stored without a copy: constructor/setter assigns an
array, Date, or mutable collection parameter directly to a field
(this.f = param) instead of clone()/List.copyOf/Arrays.copyOf
(SpotBugs EI_EXPOSE_REP2); C++ stores a raw pointer/reference
parameter into a member of a class exposed to plugins/callbacks
Checked here: java, csharp.

## Reported

```
this.allowedRoles = roles;
```

## Not reported

```
this.allowedRoles = List.copyOf(roles);
```

## Suppress it

Put `rcanary: ignore RC6405` in a comment on the line, or on the line above.

