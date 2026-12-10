# RC5127: Operator Precedence Logic Error

- **Rule:** `RC5127`
- **Slug:** `precedence-pitfall`
- **CWE:** CWE-783
- **Severity:** warning
- **Precision:** high
- **Languages:** c, cpp, java, javascript, typescript, python

## What it reports

precedence pitfalls: bitwise & | ^ with ==/!= operand unparenthesised
(x & M == v); shift with + operand; assignment-in-comparison (fd =
open() < 0); R 1:n-1 and -x^2 shapes; Python a & b == c Checked here:
c, cpp, java, javascript, typescript, python.

## Reported

```
if (flags & MASK == 0)
```

## Not reported

```
if ((flags & MASK) == 0)
```

## Suppress it

Put `rcanary: ignore RC5127` in a comment on the line, or on the line above.

