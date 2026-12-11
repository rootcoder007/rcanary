# RC4104: Use of Incorrect Operator

- **Rule:** `RC4104`
- **Slug:** `vector-logic-in-if`
- **CWE:** CWE-480
- **Severity:** note
- **Precision:** high
- **Languages:** r

## What it reports

Aggregate of assign-in-condition (CWE-481), comparison-no-effect
(CWE-482), string-literal-pointer-compare (CWE-597),
object-reference-compare (CWE-595); plus R: top-level & or | inside
if()/while() condition (vector logic where scalar && / || meant);
Python: `is`/`is not` with a str/int literal. Checked here: r.

## Reported

```
if (is.null(x) | x > 0) stop("bad")
```

## Not reported

```
if (is.null(x) || x > 0) stop("bad")
```

## Suppress it

Put `rkanary: ignore RC4104` in a comment on the line, or on the line above.

