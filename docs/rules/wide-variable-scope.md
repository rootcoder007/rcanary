# RC5162: Declaration of Variable with Unnecessarily Wide Scope

- **Rule:** `RC5162`
- **Slug:** `wide-variable-scope`
- **CWE:** CWE-1126
- **Severity:** note
- **Precision:** low
- **Languages:** c, cpp, java

## What it reports

local declared at function scope but used only inside one nested block
(C/C++/Java); R package top-level object referenced by only one
function Checked here: c, cpp, java.

## Reported

```
void f(int *a, int *b, int n) { int tmp; for (int i = 0; i < n; i++) { tmp = a[i]; b[i] = tmp; } }
```

## Not reported

```
void f(int *a, int *b, int n) { for (int i = 0; i < n; i++) { int tmp = a[i]; b[i] = tmp; } }
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC5162` in a comment on the line, or on the line above.

