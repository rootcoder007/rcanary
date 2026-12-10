# RC4107: Comparison of Classes by Name

- **Rule:** `RC4107`
- **Slug:** `class-name-comparison`
- **CWE:** CWE-486
- **Severity:** note
- **Precision:** high
- **Languages:** r, java, python

## What it reports

R: class(x) compared with ==, !=, %in% or identical() to a string
literal (use inherits()). Java: getClass().getName()/getSimpleName()
compared with .equals or ==. Python: type(x).__name__ == literal.
Checked here: r, java, python.

## Reported

```
if (class(x) == "data.frame") f(x)
```

## Not reported

```
if (inherits(x, "data.frame")) f(x)
```

## Suppress it

Put `rcanary: ignore RC4107` in a comment on the line, or on the line above.

