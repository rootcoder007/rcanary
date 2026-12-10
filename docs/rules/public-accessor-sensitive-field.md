# RC6443: Access to Critical Private Variable via Public Method

- **Rule:** `RC6443`
- **Slug:** `public-accessor-sensitive-field`
- **CWE:** CWE-767
- **Severity:** warning
- **Precision:** low
- **Languages:** java, csharp

## What it reports

public method/getter/setter (Java/C# public, C++ public:, R6 public
list) that returns or assigns a private field whose name matches
password|secret|key|token|balance|role|privilege, with no
authorization/validation call in the body Checked here: java, csharp.

## Reported

```
public void setRole(String r){ this.role = r; }
```

## Not reported

```
public void setRole(String r){ authz.requireAdmin(); this.role = r; }
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC6443` in a comment on the line, or on the line above.

