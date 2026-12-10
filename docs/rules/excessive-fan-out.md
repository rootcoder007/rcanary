# RC4212: Invokable Control Element with Large Number of Outward Calls

- **Rule:** `RC4212`
- **Slug:** `excessive-fan-out`
- **CWE:** CWE-1048
- **Severity:** note
- **Precision:** low
- **Languages:** r

## What it reports

per function, count distinct callees defined outside the function's own
file/class/module (AST call list); flag > 30 (configurable) Checked
here: r.

## Reported

```
f <- function(d) { a::x1(d); a::x2(d); a::x3(d); a::x4(d); a::x5(d); a::x6(d); a::x7(d); a::x8(d); a::x9(d); a::x10(d); b::x1(d); b::x2(d); b::x3(d); b::x4(d); b::x5(d); b::x6(d); b::x7(d); b::x8(d); b::x9(d); b::x10(d); c::x1(d); c::x2(d); c::x3(d); c::x4(d); c::x5(d); c::x6(d); c::x7(d); c::x8(d); c::x9(d); c::x10(d) }
```

## Not reported

```
f <- function(d) { a::x1(d); b::x2(d) }
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC4212` in a comment on the line, or on the line above.

