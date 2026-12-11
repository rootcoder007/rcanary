# RC6411: Reliance on Package-level Scope

- **Rule:** `RC6411`
- **Slug:** `unsealed-package-security`
- **CWE:** CWE-487
- **Severity:** note
- **Precision:** low
- **Languages:** java

## What it reports

Java: package-private (no modifier) methods/fields whose names match
auth|admin|password|secret|key|token|check(Access|Permission) in a jar
whose META-INF/MANIFEST.MF lacks `Sealed: true` (and module-info.java
absent). Checked here: java.

## Reported

```
class Auth {
    boolean checkAdmin(String u) { return false; }
}
```

## Not reported

```
class Auth {
    private boolean checkAdmin(String u) { return false; }
}
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC6411` in a comment on the line, or on the line above.

