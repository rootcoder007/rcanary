# RC5151: Data Element Aggregating an Excessively Large Number of Non-Primitive Elements

- **Rule:** `RC5151`
- **Slug:** `oversized-aggregate-type`
- **CWE:** CWE-1043
- **Severity:** note
- **Precision:** low
- **Languages:** r, cpp

## What it reports

class/struct/S4 setClass/R6 with more than 30 members whose type is
non-primitive Checked here: r, cpp.

## Reported

```
setClass("Big", representation(a1 = "M", a2 = "M", a3 = "M", a4 = "M", a5 = "M", a6 = "M", a7 = "M", a8 = "M", a9 = "M", a10 = "M", a11 = "M", a12 = "M", a13 = "M", a14 = "M", a15 = "M", a16 = "M", a17 = "M", a18 = "M", a19 = "M", a20 = "M", a21 = "M", a22 = "M", a23 = "M", a24 = "M", a25 = "M", a26 = "M", a27 = "M", a28 = "M", a29 = "M", a30 = "M", a31 = "M"))
```

## Not reported

```
setClass("Small", representation(model = "M", fit = "F"))
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC5151` in a comment on the line, or on the line above.

