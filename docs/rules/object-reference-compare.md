# RC6438: Comparison of Object References Instead of Object Contents

- **Rule:** `RC6438`
- **Slug:** `object-reference-compare`
- **CWE:** CWE-595
- **Severity:** warning
- **Precision:** medium
- **Languages:** java, python

## What it reports

Java: == / != between two operands of non-primitive declared types
(String, boxed Integer/Long, in-repo classes) other than null/enum;
Python: `is` between non-singleton values; JS: === between two
object/array literals or new expressions; C: aggregate of
string-literal-pointer-compare (597). Checked here: java, python.

## Reported

```
if (a.getId() == b.getId()) save();
```

## Not reported

```
if (a.getId().equals(b.getId())) save();
```

## Suppress it

Put `rkanary: ignore RC6438` in a comment on the line, or on the line above.

