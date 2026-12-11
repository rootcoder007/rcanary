# RC6821: Method Containing Access of a Member Element from Another Class

- **Rule:** `RC6821`
- **Slug:** `foreign-member-access`
- **CWE:** CWE-1090
- **Severity:** note
- **Precision:** low
- **Languages:** r, python

## What it reports

method of class A reads/writes a data member of an object of a
different class B directly (C++/Java obj.field, R x@slot where x is
not the method's class, R6 other$.__enclos_env__$private, Python
other._attr) Checked here: r, python.

## Reported

```
setMethod("total", "Cart", function(x) x@acct@balance)
```

## Not reported

```
setMethod("total", "Cart", function(x) balance(x@acct))
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC6821` in a comment on the line, or on the line above.

