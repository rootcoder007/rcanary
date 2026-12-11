# RC6430: J2EE Bad Practices: Non-serializable Object Stored in Session

- **Rule:** `RC6430`
- **Slug:** `nonserializable-session-attr`
- **CWE:** CWE-579
- **Severity:** warning
- **Precision:** low
- **Languages:** java

## What it reports

HttpSession.setAttribute(name, value) where value's declared type is an
in-repo class that does not implement Serializable (resolved from
local class declarations). Checked here: java.

## Reported

```
class Cart {}
void add(HttpSession session) { session.setAttribute("cart", new Cart()); }
```

## Not reported

```
class Cart implements Serializable {}
void add(HttpSession session) { session.setAttribute("cart", new Cart()); }
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC6430` in a comment on the line, or on the line above.

